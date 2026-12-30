"""Zero-MCP OpenAPI schema filtering, operationId shortening, and schema pruning."""

import copy
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from fastapi.openapi.utils import get_openapi
from starlette.routing import BaseRoute

DEFAULT_MAX_OPERATION_ID_LENGTH = 64
DEFAULT_HTTP_METHODS: frozenset[str] = frozenset(
    {"get", "post", "patch", "put", "delete"}
)

_OPENAPI_HTTP_METHODS: frozenset[str] = frozenset(
    {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
)
_COMPONENT_REF_PREFIX = "#/components/"


def _collect_component_refs(node: Any, out: set[tuple[str, str]]) -> None:
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith(_COMPONENT_REF_PREFIX):
            section, sep, remainder = ref[len(_COMPONENT_REF_PREFIX) :].partition("/")
            if sep and section and remainder:
                raw_name = remainder.split("/", 1)[0]
                name = raw_name.replace("~1", "/").replace("~0", "~")
                if name:
                    out.add((section, name))
        for value in node.values():
            _collect_component_refs(value, out)
    elif isinstance(node, list):
        for item in node:
            _collect_component_refs(item, out)


def _prune_unreferenced_schemas_in_place(schema: dict[str, Any]) -> None:
    components = schema.get("components")
    if not isinstance(components, dict):
        return
    schemas = components.get("schemas")
    if not isinstance(schemas, dict):
        return

    initial_refs: set[tuple[str, str]] = set()
    if "paths" in schema:
        _collect_component_refs(schema["paths"], initial_refs)
    if "webhooks" in schema:
        _collect_component_refs(schema["webhooks"], initial_refs)

    visited: set[tuple[str, str]] = set()
    referenced_schemas: set[str] = set()
    queue = list(initial_refs)
    while queue:
        ref_key = queue.pop()
        if ref_key in visited:
            continue
        section, name = ref_key
        section_map = components.get(section)
        if not isinstance(section_map, dict) or name not in section_map:
            continue
        visited.add(ref_key)
        if section == "schemas":
            referenced_schemas.add(name)
        nested_refs: set[tuple[str, str]] = set()
        _collect_component_refs(section_map[name], nested_refs)
        for nested in nested_refs:
            if nested not in visited:
                queue.append(nested)

    components["schemas"] = {
        name: definition
        for name, definition in schemas.items()
        if name in referenced_schemas
    }


def prune_unreferenced_schemas(schema: Mapping[str, Any]) -> dict[str, Any]:
    """Return a deep copy with only transitively referenced component schemas kept."""
    copied: dict[str, Any] = copy.deepcopy(dict(schema))
    _prune_unreferenced_schemas_in_place(copied)
    return copied


def _matches_prefix(path: str, prefix: str) -> bool:
    if not prefix:
        return False
    if prefix == "/":
        return True
    if prefix.endswith("/"):
        return path.startswith(prefix)
    return path == prefix or path.startswith(f"{prefix}/")


def _allocate_operation_id(
    raw_id: str,
    *,
    seen: set[str],
    split_token: str | None,
    max_length: int,
) -> str:
    base_id = (raw_id.split(split_token, 1)[0] or raw_id) if split_token else raw_id

    candidate = base_id[:max_length]
    if candidate in seen:
        suffix_index = 2
        while True:
            tag = f"_{suffix_index}"
            if max_length <= len(tag):
                raise ValueError(
                    f"max_operation_id_length={max_length} cannot fit unique "
                    f"suffix {tag!r} for operationId {base_id!r}"
                )
            candidate = f"{base_id[: max_length - len(tag)]}{tag}"
            if candidate not in seen:
                break
            suffix_index += 1

    seen.add(candidate)
    return candidate


def prune_openapi_schema(
    schema: Mapping[str, Any],
    *,
    server_url: str | None = None,
    include_prefixes: tuple[str, ...] = (),
    exclude_prefixes: tuple[str, ...] = (),
    path_filter: Callable[[str], bool] | None = None,
    http_methods: frozenset[str] = DEFAULT_HTTP_METHODS,
    operation_id_split_token: str | None = None,
    max_operation_id_length: int = DEFAULT_MAX_OPERATION_ID_LENGTH,
    bearer_scheme_name: str | None = "HTTPBearer",
    bearer_description: str | None = None,
    prune_schemas: bool = True,
) -> dict[str, Any]:
    """Filter paths/methods, shorten operationIds, set auth, and prune schemas."""
    if max_operation_id_length < 1:
        raise ValueError("max_operation_id_length must be >= 1")

    pruned: dict[str, Any] = copy.deepcopy(dict(schema))

    if server_url is not None:
        cleaned_server = server_url.strip().rstrip("/")
        if cleaned_server:
            pruned["servers"] = [{"url": cleaned_server}]

    allowed_methods = frozenset(method.lower() for method in http_methods)
    seen_operation_ids: set[str] = set()

    raw_paths = pruned.get("paths")
    if isinstance(raw_paths, dict):
        filtered_paths: dict[str, Any] = {}
        for path, path_item in raw_paths.items():
            if not isinstance(path, str) or not isinstance(path_item, dict):
                continue
            if include_prefixes and not any(
                _matches_prefix(path, prefix) for prefix in include_prefixes
            ):
                continue
            if exclude_prefixes and any(
                _matches_prefix(path, prefix) for prefix in exclude_prefixes
            ):
                continue
            if path_filter is not None and not path_filter(path):
                continue

            new_path_item: dict[str, Any] = {}
            retained_ops = 0
            for key, value in path_item.items():
                lower_key = key.lower()
                if lower_key in allowed_methods:
                    retained_ops += 1
                    if isinstance(value, dict):
                        raw_op_id = value.get("operationId")
                        if isinstance(raw_op_id, str) and raw_op_id:
                            value["operationId"] = _allocate_operation_id(
                                raw_op_id,
                                seen=seen_operation_ids,
                                split_token=operation_id_split_token,
                                max_length=max_operation_id_length,
                            )
                        if bearer_scheme_name:
                            value["security"] = [{bearer_scheme_name: []}]
                    new_path_item[key] = value
                elif lower_key in _OPENAPI_HTTP_METHODS:
                    continue
                else:
                    new_path_item[key] = value

            if retained_ops > 0:
                filtered_paths[path] = new_path_item

        pruned["paths"] = filtered_paths

    if bearer_scheme_name:
        pruned["security"] = [{bearer_scheme_name: []}]
        components = pruned.get("components")
        if not isinstance(components, dict):
            components = {}
            pruned["components"] = components
        scheme_def: dict[str, Any] = {
            "type": "http",
            "scheme": "bearer",
        }
        if bearer_description is not None:
            scheme_def["description"] = bearer_description
        components["securitySchemes"] = {bearer_scheme_name: scheme_def}

    if prune_schemas:
        _prune_unreferenced_schemas_in_place(pruned)

    return pruned


def build_pruned_openapi_schema(
    *,
    title: str,
    version: str,
    routes: Sequence[BaseRoute],
    description: str | None = None,
    server_url: str | None = None,
    include_prefixes: tuple[str, ...] = (),
    exclude_prefixes: tuple[str, ...] = (),
    path_filter: Callable[[str], bool] | None = None,
    http_methods: frozenset[str] = DEFAULT_HTTP_METHODS,
    operation_id_split_token: str | None = None,
    max_operation_id_length: int = DEFAULT_MAX_OPERATION_ID_LENGTH,
    bearer_scheme_name: str | None = "HTTPBearer",
    bearer_description: str | None = None,
    prune_schemas: bool = True,
) -> dict[str, Any]:
    """Generate a FastAPI OpenAPI schema and return its pruned representation."""
    raw_schema = get_openapi(
        title=title,
        version=version,
        description=description,
        routes=routes,
    )
    return prune_openapi_schema(
        raw_schema,
        server_url=server_url,
        include_prefixes=include_prefixes,
        exclude_prefixes=exclude_prefixes,
        path_filter=path_filter,
        http_methods=http_methods,
        operation_id_split_token=operation_id_split_token,
        max_operation_id_length=max_operation_id_length,
        bearer_scheme_name=bearer_scheme_name,
        bearer_description=bearer_description,
        prune_schemas=prune_schemas,
    )


__all__ = [
    "DEFAULT_HTTP_METHODS",
    "DEFAULT_MAX_OPERATION_ID_LENGTH",
    "build_pruned_openapi_schema",
    "prune_openapi_schema",
    "prune_unreferenced_schemas",
]
