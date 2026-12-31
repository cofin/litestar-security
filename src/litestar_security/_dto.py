"""Spell every generated route body in one convention, in both directions.

Litestar's DTO layer converts on the way in and on the way out and reports the
converted shape to OpenAPI, so one policy on :class:`SecurityConfig` reaches the
wire, the document, and therefore a generated client. It is always installed,
because the measured cost is around twenty microseconds against an Argon2
verification measured in milliseconds, and one code path is easier to reason
about than two.

Two things the stock DTO layer does not do, and this module supplies:

* **Stable component keys.** Litestar names a transfer struct after the handler
  that produced it, so ``LocalCredentials`` reaches the document as
  ``LoginLocalCredentialsRequestBody`` even with no rename strategy at all. A
  component key is a generated client's type name, so every transfer struct is
  named after the model it mirrors instead - nested models included - and one
  struct is shared by every handler naming the same model, because several
  structs claiming one qualified name make the schema registry refuse to build
  the document.
* **Unions.** Four generated handlers return one of two bodies, and a DTO
  cannot narrow to a union. :class:`WireUnionBackend` holds one ordinary
  backend per struct arm and composes them.
"""

import inspect
from dataclasses import replace
from types import MethodType
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, TypeVar, Union, cast, get_args
from weakref import WeakValueDictionary

from litestar import MediaType, Response
from litestar.dto import DTOConfig, MsgspecDTO
from litestar.exceptions import ImproperlyConfiguredException
from litestar.typing import FieldDefinition
from litestar.utils.signature import ParsedSignature

from litestar_security._compat import (
    HAS_DTO_CODEGEN_BACKEND,
    DTOBackendBase,
    WireBackendBase,
    build_annotation_for_backend,
    init_dto_subclass,
    is_body_field,
    register_union_backend,
    transform_router_handlers,
)
from litestar_security.schema import WirePolicy, WireStruct

if TYPE_CHECKING:
    from collections.abc import Collection, Mapping
    from collections.abc import Set as AbstractSet

    import msgspec
    from litestar import Router
    from litestar.connection import ASGIConnection
    from litestar.dto import AbstractDTO

__all__ = (
    "MAX_NESTED_DEPTH",
    "WireBackend",
    "WireDTO",
    "WireUnionBackend",
    "WireUnionDTO",
    "apply_wire_dtos",
    "union_wire_dto",
    "wire_dto",
    "wire_struct",
)

T = TypeVar("T", bound="msgspec.Struct | Collection[msgspec.Struct]")

MAX_NESTED_DEPTH = 4
"""How deep a generated schema may nest before its leaves are dropped.

``DTOConfig.max_nested_depth`` defaults to ``1`` and exceeding it does not
raise: the field is silently dropped from the OpenAPI schema *and* from the
wire. That failure is invisible, so the limit is set here rather than defaulted,
with room above the deepest generated schema. It is not an application setting -
it describes this library's own schemas, and the only thing an application could
achieve by lowering it is losing data.
"""


def apply_wire_dtos(router: "Router", policy: WirePolicy) -> "Router":
    """Spell every body one freshly built generated router sends or accepts alike.

    Args:
        router: The router the feature just built.
        policy: How its bodies are spelled on the wire.

    Returns:
        The router with wire DTOs attached to its handlers.
    """
    return transform_router_handlers(router, lambda handler, namespace: _wire_dto_changes(handler, namespace, policy))


def wire_dto(schema: "type[WireStruct]", policy: WirePolicy) -> "type[WireDTO[Any]]":
    """Build the DTO wrapper that spells one schema in an application's convention.

    Args:
        schema: The generated-route schema the handler sends or receives.
        policy: How that schema is spelled on the wire.

    Returns:
        One DTO class per schema and policy.
    """
    key = (schema, policy)
    cached = _DTO_TYPES.get(key)
    if cached is None:
        cached = cast("type[WireDTO[Any]]", cast("Any", WireDTO)[_annotated(schema, policy)])
        if not HAS_DTO_CODEGEN_BACKEND:
            cast("Any", cached).__schema_name__ = schema.__name__
        _DTO_TYPES[key] = cached
    return cached


def union_wire_dto(
    union: Any,  # noqa: ANN401 - a union of schemas is not itself a type
    policy: WirePolicy,
) -> "type[WireUnionDTO[Any]]":
    """Build the DTO wrapper for a handler that returns one of several bodies.

    Args:
        union: The union of the bodies the handler may return.
        policy: How the schemas in it are spelled on the wire.

    Returns:
        One DTO class per union and policy.
    """
    key = (union, policy)
    cached = _UNION_DTO_TYPES.get(key)
    if cached is None:
        cached = cast("type[WireUnionDTO[Any]]", cast("Any", WireUnionDTO)[_annotated(union, policy)])
        _UNION_DTO_TYPES[key] = cached
    return cached


def wire_struct(schema: "type[WireStruct]", policy: WirePolicy) -> "type[msgspec.Struct]":
    """Return the renamed struct one schema reaches the wire as.

    Args:
        schema: The generated-route schema the specification documents.
        policy: How that schema is spelled on the wire.

    Returns:
        The same struct the handler's own DTO transfers through.
    """
    dto = wire_dto(schema, policy)
    cached = WireBackend.transfer_model_for(schema, dto.config)
    if cached is not None:
        return cached
    return WireBackend(
        dto_factory=dto,
        field_definition=FieldDefinition.from_annotation(schema),
        model_type=schema,
        handler_id=f"{schema.__module__}.{schema.__qualname__}",
        is_data_field=False,
        wrapper_attribute_name=None,
    ).transfer_model_type


class WireBackend(WireBackendBase):
    """A DTO backend that names transfer structs after the models they mirror."""

    __slots__ = ("_models",)

    _transfer_models: ClassVar[WeakValueDictionary[tuple[Any, ...], "type[msgspec.Struct]"]] = WeakValueDictionary()
    _transfer_shapes: ClassVar[dict[tuple[Any, ...], tuple[Any, ...]]] = {}

    @classmethod
    def transfer_model_for(
        cls,
        model_type: Any,  # noqa: ANN401 - Litestar hands a backend an unconstrained model
        config: DTOConfig,
    ) -> "type[msgspec.Struct] | None":
        """Return the struct already built for one model under one configuration.

        Args:
            model_type: The schema to look up.
            config: The DTO configuration carrying the wire policy.

        Returns:
            The cached struct, or ``None`` when nothing has built it yet.
        """
        name_key = (model_type, cls._policy_key(config))
        shape = cls._transfer_shapes.get(name_key)
        if shape is None:
            return None
        cache_key = (*name_key, shape)
        return cls._transfer_models.get(cache_key)

    def parse_model(  # noqa: PLR0913, PLR0917 - matches Litestar 2 and 3 DTOBackend.parse_model signature
        self,
        model_type: Any,  # noqa: ANN401 - the signature Litestar reduces a model with
        exclude: "AbstractSet[str]",
        include: "AbstractSet[str]",
        rename_fields: dict[str, str],
        nested_depth: int = 0,
        name: str | None = None,
    ) -> "tuple[Any, ...]":
        """Reduce one model to its transfer fields, remembering which model they came from."""
        if HAS_DTO_CODEGEN_BACKEND:
            field_definitions = super().parse_model(
                model_type=model_type,
                exclude=exclude,
                include=include,
                rename_fields=rename_fields,
                nested_depth=nested_depth,
            )
        else:
            field_definitions = cast("Any", super()).parse_model(
                model_type=model_type,
                exclude=exclude,
                include=include,
                rename_fields=rename_fields,
                nested_depth=nested_depth,
                name=name,
            )
        self._model_of_fields[id(field_definitions)] = (field_definitions, model_type)
        return field_definitions

    def create_transfer_model_type(
        self, model_name: str, field_definitions: "tuple[Any, ...]"
    ) -> "type[msgspec.Struct]":
        """Return one struct per model and policy, named after the model.

        Args:
            model_name: The name Litestar would have used, kept only when the
                model behind the fields cannot be recovered.
            field_definitions: The transfer fields the struct is built from.

        Returns:
            The transfer struct, shared with every other handler naming the same
            model under the same policy.

        Raises:
            ImproperlyConfiguredException: If one model needs two different
                transfer shapes under one policy, which one component key cannot
                serve.
        """
        entry = self._model_of_fields.get(id(field_definitions))
        if entry is None or entry[0] is not field_definitions:  # pragma: no cover - every parse records its model
            return super().create_transfer_model_type(model_name=model_name, field_definitions=field_definitions)
        model_type = entry[1]
        name_key = (model_type, self._policy_key(cast("DTOConfig", cast("Any", self).dto_factory.config)))
        shape = tuple(
            (field.name, field.is_excluded, field.is_partial, field.serialization_name) for field in field_definitions
        )
        previous = self._transfer_shapes.get(name_key)
        if previous is not None and previous != shape:
            message = (
                f"Generated schema {model_type.__name__} needs two different wire shapes under one policy, "
                "and one OpenAPI component cannot describe both"
            )
            raise ImproperlyConfiguredException(detail=message)
        cache_key = (*name_key, shape)
        cached = self._transfer_models.get(cache_key)
        if cached is not None:
            return cached
        struct = self._mirroring_defaults(
            super().create_transfer_model_type(model_name=model_type.__name__, field_definitions=field_definitions),
            model_type,
        )
        if not HAS_DTO_CODEGEN_BACKEND:
            cast("Any", struct).__schema_component_key__ = model_type.__name__
        self._transfer_shapes[name_key] = shape
        self._transfer_models[cache_key] = struct
        return struct

    @property
    def _model_of_fields(self) -> "dict[int, tuple[Any, Any]]":
        """Return the field-to-model map populated before subclass ``__init__`` finishes."""
        store = getattr(self, "_models", None)
        if store is None:
            store = {}
            object.__setattr__(self, "_models", store)
        return cast("dict[int, tuple[Any, Any]]", store)

    @staticmethod
    def _mirroring_defaults(
        struct: "type[msgspec.Struct]",
        model_type: Any,  # noqa: ANN401 - the model a transfer struct mirrors
    ) -> "type[msgspec.Struct]":
        """Carry the model's ``omit_defaults`` onto the struct that replaces it on the wire."""
        config = getattr(model_type, "__struct_config__", None)
        if config is None or config.omit_defaults == struct.__struct_config__.omit_defaults:
            return struct
        attrs: dict[str, Any] = {}
        for marker in ("__schema_group__", "__schema_component_key__"):
            if hasattr(struct, marker):
                attrs[marker] = getattr(struct, marker)
        return cast("type[msgspec.Struct]", type(struct.__name__, (struct,), attrs, omit_defaults=config.omit_defaults))

    @staticmethod
    def _policy_key(config: DTOConfig) -> tuple[Any, ...]:
        return (config.rename_strategy, config.forbid_unknown_fields, config.max_nested_depth)


class WireUnionBackend(DTOBackendBase):
    """A backend holding one ordinary backend per struct arm of a union."""

    __slots__ = ("arm_backends",)

    def __init__(  # noqa: PLR0913, PLR0917 - the signature Litestar constructs a backend with
        self,
        dto_factory: "type[AbstractDTO[Any]]",
        field_definition: FieldDefinition,
        handler_id: str,
        is_data_field: bool,  # noqa: FBT001 - same
        model_type: Any,  # noqa: ANN401 - the union this backend was built for
        wrapper_attribute_name: str | None,
    ) -> None:
        """Compose one backend per struct arm."""
        self.dto_factory = dto_factory  # type: ignore[misc]  # replaces the constructor rather than extending it
        self.field_definition = field_definition  # type: ignore[misc]  # same
        self.is_data_field = is_data_field  # type: ignore[misc]  # same
        self.handler_id = handler_id  # type: ignore[misc]  # same
        self.model_type = model_type  # type: ignore[misc]  # same
        self.wrapper_attribute_name = wrapper_attribute_name  # type: ignore[misc]  # same
        self.attribute_accessor = dto_factory.attribute_accessor
        self.dto_data_type = None
        self.parsed_field_definitions = ()
        self.arm_backends: dict[Any, WireBackend] = {}
        annotation: Any = field_definition.annotation
        transfer_arms: list[Any] = []
        for arm in get_args(model_type):
            if not _renames(arm):
                transfer_arms.append(arm)
                continue
            backend = WireBackend(
                dto_factory=dto_factory,
                field_definition=FieldDefinition.from_annotation(arm),
                handler_id=f"{handler_id}::{arm.__name__}",
                is_data_field=is_data_field,
                model_type=arm,
                wrapper_attribute_name=None,
            )
            self.arm_backends[arm] = backend
            transfer_arms.append(backend.transfer_model_type)
            annotation = build_annotation_for_backend(
                arm, FieldDefinition.from_annotation(annotation), backend.transfer_model_type
            )
        self.transfer_model_type = Union[tuple(transfer_arms)]  # type: ignore[assignment]  # noqa: UP007 - Union[] is the only form that accepts a tuple
        self.annotation = annotation

    def encode_data(self, data: Any) -> Any:  # noqa: ANN401 - Litestar transfers whatever the handler returned
        """Transfer whichever arm the handler actually returned."""
        value: Any = data
        if self.wrapper_attribute_name is not None:
            wrapped = self.attribute_accessor(value, self.wrapper_attribute_name)
            if (backend := self._backend_for(wrapped)) is not None:
                setattr(value, self.wrapper_attribute_name, self._encoded(backend, wrapped))
            return value
        if (backend := self._backend_for(value)) is not None:
            return self._encoded(backend, value)
        if not isinstance(value, Response):
            return value
        response = cast("Any", value)
        content: Any = response.content
        if (inner := self._backend_for(content)) is not None:
            response.content = self._encoded(inner, content)
        return response

    def populate_data_from_raw(self, raw: bytes, asgi_connection: "ASGIConnection[Any, Any, Any, Any]") -> Any:  # noqa: ANN401 - the signature Litestar decodes a body with
        """Reject a request body narrowed to a union."""
        del raw, asgi_connection
        message = "A generated request body cannot be narrowed to a union of schemas"
        raise ImproperlyConfiguredException(detail=message)

    def _backend_for(self, value: Any) -> "WireBackend | None":  # noqa: ANN401 - any returned value may be an arm
        return next((backend for arm, backend in self.arm_backends.items() if isinstance(value, arm)), None)

    @staticmethod
    def _encoded(backend: "WireBackend", value: Any) -> Any:  # noqa: ANN401 - transfers whatever the handler returned
        """Transfer one value through a backend without inheriting Litestar's open return type."""
        return cast(
            "Any",
            backend.encode_data(value),  # pyright: ignore[reportUnknownMemberType] - unparameterized alias
        )


class WireDTO(MsgspecDTO[T]):
    """A msgspec DTO installing :class:`WireBackend`."""

    @classmethod
    def create_for_field_definition(
        cls, field_definition: FieldDefinition, handler_id: str, backend_cls: "type[DTOBackendBase] | None" = None
    ) -> Any:  # noqa: ANN401 - returns DTOBackend on Litestar 3 and None on Litestar 2
        """Create this handler's backend, defaulting to the wire backend."""
        return super().create_for_field_definition(
            field_definition=field_definition, handler_id=handler_id, backend_cls=backend_cls or WireBackend
        )

    def __init_subclass__(cls, **kwargs: Any) -> None:  # noqa: ANN401 - the class creation keywords Python passes
        """Give every narrowed DTO class its own backend registry on Litestar 2."""
        super().__init_subclass__(**kwargs)
        init_dto_subclass(cls)


class WireUnionDTO(WireDTO[T]):
    """A wire DTO for a handler that returns one of several bodies."""

    def __class_getitem__(cls, annotation: Any) -> "type[WireUnionDTO[T]]":  # noqa: ANN401 - a union is not a type
        """Narrow this DTO to a union, which the base class refuses."""
        field_definition = FieldDefinition.from_annotation(annotation)
        config = cls.get_dto_config_from_annotated_type(field_definition) or DTOConfig()
        return cast(
            "type[WireUnionDTO[T]]",
            type(
                f"{cls.__name__}[{annotation}]", (cls,), {"config": config, "model_type": field_definition.annotation}
            ),
        )

    @classmethod
    def is_supported_model_type_field(cls, field_definition: FieldDefinition) -> bool:
        """Report that this DTO applies to the handler's return annotation."""
        del field_definition
        return True

    @classmethod
    def create_for_field_definition(
        cls, field_definition: FieldDefinition, handler_id: str, backend_cls: "type[DTOBackendBase] | None" = None
    ) -> Any:  # noqa: ANN401 - returns DTOBackend on Litestar 3 and None on Litestar 2
        """Create one union backend for this handler."""
        del backend_cls
        if is_body_field(field_definition):
            message = "A generated request body cannot be narrowed to a union of schemas"
            raise ImproperlyConfiguredException(detail=message)

        def build() -> WireUnionBackend:
            inner, wrapper_attribute_name = cls._unwrap(field_definition)
            return WireUnionBackend(
                dto_factory=cls,
                field_definition=inner,
                handler_id=handler_id,
                is_data_field=False,
                model_type=cls.model_type,
                wrapper_attribute_name=wrapper_attribute_name,
            )

        return register_union_backend(cls, handler_id, build)

    @classmethod
    def _unwrap(cls, field_definition: FieldDefinition) -> tuple[FieldDefinition, str | None]:
        resolved = cls.resolve_model_type(field_definition=field_definition)
        if resolved.annotation is cls.model_type or resolved.origin is None:
            return field_definition, None
        for candidate in resolved.inner_types:
            if cls.resolve_model_type(candidate).annotation != cls.model_type:
                continue
            for attribute, attribute_type in cls.get_model_type_hints(resolved.origin).items():
                if attribute_type.is_type_var or any(inner.is_type_var for inner in attribute_type.inner_types):
                    return candidate, attribute
            return candidate, None
        return field_definition, None


_DTO_TYPES: "WeakValueDictionary[tuple[Any, WirePolicy], type[WireDTO[Any]]]" = WeakValueDictionary()
_UNION_DTO_TYPES: "WeakValueDictionary[tuple[Any, WirePolicy], type[WireUnionDTO[Any]]]" = WeakValueDictionary()


def _annotated(
    annotation: Any,  # noqa: ANN401 - carries a schema or a union of them
    policy: WirePolicy,
) -> Any:  # noqa: ANN401 - an Annotated alias is not a type
    return Annotated[
        annotation,
        DTOConfig(
            rename_strategy=policy.rename,
            forbid_unknown_fields=policy.forbid_unknown_fields,
            max_nested_depth=MAX_NESTED_DEPTH,
        ),
    ]


def _parse_handler_signature(fn: Any, signature_namespace: "Mapping[str, Any]") -> ParsedSignature:  # noqa: ANN401 - arbitrary handler callable
    raw_signature = inspect.signature(fn)
    params = tuple(raw_signature.parameters.values())
    target = (
        MethodType(fn, object())
        if params and params[0].name in {"self", "cls"} and params[0].annotation is inspect.Parameter.empty
        else fn
    )
    return ParsedSignature.from_fn(target, dict(signature_namespace))


def _wire_dto_changes(
    handler: Any,  # noqa: ANN401 - one of several Litestar handler types
    signature_namespace: "Mapping[str, Any]",
    policy: WirePolicy,
) -> dict[str, Any]:
    """Compute request, response, and error-response wire DTO updates for one route handler."""
    signature = _parse_handler_signature(handler.fn, signature_namespace)
    changes: dict[str, Any] = {}
    attached = False
    data_field = next((param for param in signature.parameters.values() if is_body_field(param)), None)
    if data_field is not None and (found := _wire_model(data_field)) is not None and not found[1]:
        changes["dto"] = wire_dto(found[0], policy)
        attached = True
    if (found := _wire_model(signature.return_type)) is not None:
        model, is_union = found
        changes["return_dto"] = union_wire_dto(model, policy) if is_union else wire_dto(model, policy)
        attached = True
    if getattr(handler, "responses", None):
        changes["responses"] = {
            status: (
                replace(spec, data_container=wire_struct(spec.data_container, policy))
                if _renames(spec.data_container)
                else spec
            )
            for status, spec in cast("dict[int | str, Any]", handler.responses).items()
        }
    if attached and not getattr(handler, "media_type", None):
        changes["media_type"] = MediaType.JSON
    return changes


def _wire_model(field_definition: FieldDefinition) -> tuple[Any, bool] | None:
    """Return the schema a handler sends or accepts, and whether it is a union of them."""
    resolved = MsgspecDTO.resolve_model_type(field_definition)
    if _renames(resolved.annotation):
        return resolved.annotation, False
    if resolved.is_union:
        arms = get_args(resolved.annotation)
        return (resolved.annotation, True) if any(_renames(arm) for arm in arms) else None
    for inner in resolved.inner_types:
        if (found := _wire_model(inner)) is not None:
            return found
    return None


def _renames(annotation: Any) -> bool:  # noqa: ANN401 - classifies any annotation a handler declares
    return isinstance(annotation, type) and issubclass(annotation, WireStruct) and annotation.__wire_casing__
