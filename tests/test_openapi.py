"""Unit tests for zero-MCP OpenAPI schema pruning helpers."""

import copy
from typing import Any

import pytest
from fastapi import FastAPI
from pydantic import BaseModel

from fastapi_core.openapi import (
    DEFAULT_HTTP_METHODS,
    DEFAULT_MAX_OPERATION_ID_LENGTH,
    build_pruned_openapi_schema,
    prune_openapi_schema,
    prune_unreferenced_schemas,
)


def test_prefix_boundary_matching_and_path_filter() -> None:
    raw: dict[str, Any] = {
        "openapi": "3.1.0",
        "info": {"title": "example-api", "version": "1.0.0"},
        "paths": {
            "/api/v1": {"get": {"operationId": "root_v1"}},
            "/api/v1/items": {
                "parameters": [{"name": "x", "in": "query"}],
                "get": {"operationId": "list_items"},
                "options": {"operationId": "options_items"},
            },
            "/api/v1/admin/users": {"get": {"operationId": "list_admin_users"}},
            "/api/v10/items": {"get": {"operationId": "list_v10_items"}},
            "/api/v1_legacy/items": {"get": {"operationId": "list_legacy_items"}},
            "/api/v1/only-options": {"options": {"operationId": "only_options"}},
            "/healthz": {"get": {"operationId": "health"}},
        },
    }

    pruned = prune_openapi_schema(
        raw,
        server_url="https://api.example.com/",
        include_prefixes=("/api/v1",),
        exclude_prefixes=("/api/v1/admin",),
        path_filter=lambda p: p != "/api/v1",
    )

    assert pruned["servers"] == [{"url": "https://api.example.com"}]
    assert list(pruned["paths"].keys()) == ["/api/v1/items"]
    assert "options" not in pruned["paths"]["/api/v1/items"]
    assert pruned["paths"]["/api/v1/items"]["parameters"] == [
        {"name": "x", "in": "query"}
    ]

    # Trailing slash prefix requires strict startswith (excludes exact "/api/v1")
    trailing = prune_openapi_schema(
        raw,
        include_prefixes=("/api/v1/",),
        exclude_prefixes=("/api/v1/admin/",),
    )
    assert list(trailing["paths"].keys()) == ["/api/v1/items"]

    # Root prefix "/" matches all paths
    all_paths = prune_openapi_schema(raw, include_prefixes=("/",))
    assert "/healthz" in all_paths["paths"]
    assert "/api/v1/only-options" not in all_paths["paths"]


def test_operation_id_split_truncation_and_deduplication() -> None:
    assert DEFAULT_MAX_OPERATION_ID_LENGTH == 64
    assert isinstance(DEFAULT_HTTP_METHODS, frozenset)
    assert set(DEFAULT_HTTP_METHODS) == {"get", "post", "patch", "put", "delete"}

    long_base = "very_long_operation_name_" + ("x" * 60)
    raw: dict[str, Any] = {
        "openapi": "3.1.0",
        "info": {"title": "example-api", "version": "1.0.0"},
        "paths": {
            "/a": {"get": {"operationId": "list_items_api_v1_items_get"}},
            "/b": {"get": {"operationId": "list_items_api_v1_other_get"}},
            "/c": {"get": {"operationId": "list_items_api_v1_third_get"}},
            "/d": {"get": {"operationId": "_api_v1_fallback_get"}},
            "/e": {"get": {"operationId": f"{long_base}_api_v1_first"}},
            "/f": {"get": {"operationId": f"{long_base}_api_v1_second"}},
        },
    }

    pruned = prune_openapi_schema(
        raw,
        operation_id_split_token="_api_v1_",
        max_operation_id_length=32,
        bearer_scheme_name=None,
    )

    op_ids = [
        pruned["paths"][p]["get"]["operationId"]
        for p in ("/a", "/b", "/c", "/d", "/e", "/f")
    ]
    assert op_ids[0] == "list_items"
    assert op_ids[1] == "list_items_2"
    assert op_ids[2] == "list_items_3"
    assert op_ids[3] == "_api_v1_fallback_get"
    assert len(op_ids[4]) == 32
    assert len(op_ids[5]) == 32
    assert op_ids[5].endswith("_2")
    assert len(set(op_ids)) == len(op_ids)
    assert all(len(oid) <= 32 for oid in op_ids)


def test_operation_id_length_validation_errors() -> None:
    with pytest.raises(ValueError, match="max_operation_id_length"):
        prune_openapi_schema({"paths": {}}, max_operation_id_length=0)

    duplicate_schema: dict[str, Any] = {
        "paths": {
            "/a": {"get": {"operationId": "abc"}},
            "/b": {"get": {"operationId": "abd"}},
        }
    }
    # Truncating to 2 makes both "ab", and suffix "_2" has length 2 == max_length.
    with pytest.raises(ValueError, match="cannot fit unique suffix"):
        prune_openapi_schema(duplicate_schema, max_operation_id_length=2)


def test_bearer_security_scheme_configuration_and_omission() -> None:
    raw: dict[str, Any] = {
        "openapi": "3.1.0",
        "info": {"title": "example-api", "version": "1.0.0"},
        "paths": {
            "/api/v1/items": {"get": {"operationId": "list_items"}},
        },
    }

    with_bearer = prune_openapi_schema(
        raw,
        bearer_scheme_name="HTTPBearer",
        bearer_description="Personal access token or OAuth bearer token.",
    )
    assert with_bearer["security"] == [{"HTTPBearer": []}]
    assert with_bearer["paths"]["/api/v1/items"]["get"]["security"] == [
        {"HTTPBearer": []}
    ]
    assert with_bearer["components"]["securitySchemes"] == {
        "HTTPBearer": {
            "type": "http",
            "scheme": "bearer",
            "description": "Personal access token or OAuth bearer token.",
        }
    }

    without_bearer = prune_openapi_schema(raw, bearer_scheme_name=None)
    assert "security" not in without_bearer
    assert "security" not in without_bearer["paths"]["/api/v1/items"]["get"]
    assert "components" not in without_bearer


def test_prune_unreferenced_schemas_handles_nested_cyclic_and_non_mutation() -> None:
    raw: dict[str, Any] = {
        "openapi": "3.1.0",
        "paths": {
            "/api/v1/nodes": {
                "get": {
                    "operationId": "get_nodes",
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/NodeA"}
                                }
                            }
                        }
                    },
                }
            }
        },
        "webhooks": {
            "itemUpdated": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "$ref": "#/components/schemas/WebhookEvent"
                                }
                            }
                        }
                    }
                }
            }
        },
        "components": {
            "schemas": {
                "NodeA": {
                    "type": "object",
                    "properties": {
                        "b": {"$ref": "#/components/schemas/NodeB"},
                        "self": {"$ref": "#/components/schemas/NodeA"},
                    },
                },
                "NodeB": {
                    "type": "object",
                    "properties": {
                        "a": {"$ref": "#/components/schemas/NodeA"},
                        "leaf": {"$ref": "#/components/schemas/Leaf"},
                        "dangling": {"$ref": "#/components/schemas/DoesNotExist"},
                    },
                },
                "Leaf": {"type": "string"},
                "WebhookEvent": {"type": "object"},
                "Orphan": {
                    "type": "object",
                    "properties": {
                        "child": {"$ref": "#/components/schemas/OrphanChild"}
                    },
                },
                "OrphanChild": {"type": "integer"},
            }
        },
    }
    snapshot = copy.deepcopy(raw)

    pruned = prune_unreferenced_schemas(raw)
    assert raw == snapshot
    assert set(pruned["components"]["schemas"].keys()) == {
        "NodeA",
        "NodeB",
        "Leaf",
        "WebhookEvent",
    }

    # Verify prune_schemas=False preserves orphans while still not mutating input
    unpruned = prune_openapi_schema(raw, prune_schemas=False, bearer_scheme_name=None)
    assert raw == snapshot
    assert "Orphan" in unpruned["components"]["schemas"]


def test_build_pruned_openapi_schema_end_to_end_with_fastapi() -> None:
    class TagModel(BaseModel):
        label: str

    class ItemResponse(BaseModel):
        id: str
        tags: list[TagModel]

    class InternalSecretModel(BaseModel):
        note: str

    app = FastAPI()

    @app.get("/api/v1/items", response_model=list[ItemResponse])
    def list_items() -> list[ItemResponse]:
        return []

    @app.get("/internal/debug", response_model=InternalSecretModel)
    def debug_internal() -> InternalSecretModel:
        return InternalSecretModel(note="ok")

    schema = build_pruned_openapi_schema(
        title="Example API",
        version="1.2.3",
        description="Public API subset",
        routes=app.routes,
        server_url="https://api.example.com/",
        include_prefixes=("/api/v1",),
        operation_id_split_token="_api_v1_",
        bearer_scheme_name="HTTPBearer",
        bearer_description="Bearer token auth",
    )

    assert schema["info"]["title"] == "Example API"
    assert schema["info"]["version"] == "1.2.3"
    assert schema["info"]["description"] == "Public API subset"
    assert schema["servers"] == [{"url": "https://api.example.com"}]
    assert list(schema["paths"].keys()) == ["/api/v1/items"]
    assert schema["paths"]["/api/v1/items"]["get"]["operationId"] == "list_items"
    assert schema["paths"]["/api/v1/items"]["get"]["security"] == [
        {"HTTPBearer": []}
    ]
    assert schema["security"] == [{"HTTPBearer": []}]
    assert schema["components"]["securitySchemes"]["HTTPBearer"] == {
        "type": "http",
        "scheme": "bearer",
        "description": "Bearer token auth",
    }
    schema_names = set(schema["components"]["schemas"].keys())
    assert {"ItemResponse", "TagModel"}.issubset(schema_names)
    assert "InternalSecretModel" not in schema_names


def test_prune_unreferenced_schemas_traverses_indirect_component_refs() -> None:
    raw: dict[str, Any] = {
        "openapi": "3.1.0",
        "paths": {
            "/api/v1/items": {
                "post": {
                    "operationId": "create_item",
                    "parameters": [
                        {"$ref": "#/components/parameters/FilterParam"},
                    ],
                    "requestBody": {
                        "$ref": "#/components/requestBodies/CreateItemBody",
                    },
                    "responses": {
                        "200": {
                            "$ref": "#/components/responses/ItemListResp",
                        }
                    },
                }
            }
        },
        "components": {
            "parameters": {
                "FilterParam": {
                    "name": "filter",
                    "in": "query",
                    "schema": {"$ref": "#/components/schemas/FilterSpec"},
                }
            },
            "requestBodies": {
                "CreateItemBody": {
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/CreatePayload"}
                        }
                    }
                }
            },
            "headers": {
                "XRateMeta": {
                    "schema": {"$ref": "#/components/schemas/RateMeta"},
                }
            },
            "responses": {
                "ItemListResp": {
                    "description": "ok",
                    "headers": {
                        "X-Rate-Meta": {"$ref": "#/components/headers/XRateMeta"},
                    },
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/ItemModel"}
                        }
                    },
                },
                "UnusedResp": {
                    "description": "unused",
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/UnusedOnlySchema"}
                        }
                    },
                },
            },
            "schemas": {
                "FilterSpec": {"type": "string"},
                "CreatePayload": {"type": "object"},
                "RateMeta": {"type": "integer"},
                "ItemModel": {
                    "type": "object",
                    "properties": {
                        "nested": {"$ref": "#/components/schemas/NestedDetail"}
                    },
                },
                "NestedDetail": {"type": "string"},
                "UnusedOnlySchema": {"type": "object"},
            },
        },
    }

    pruned = prune_unreferenced_schemas(raw)
    assert set(pruned["components"]["schemas"].keys()) == {
        "FilterSpec",
        "CreatePayload",
        "RateMeta",
        "ItemModel",
        "NestedDetail",
    }
    assert "UnusedOnlySchema" not in pruned["components"]["schemas"]
