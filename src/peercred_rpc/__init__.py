"""peercred_rpc: a JSON-RPC 2.0 server on a Unix socket that identifies each caller from its peer credentials."""
from peercred_rpc.builder import ServerBuilder, rpc_server
from peercred_rpc.config import GrantsLocation, Limits, ServerConfig
from peercred_rpc.errors import ClientClosed, Failed, InvalidGrant, InvalidParams, NotGranted, RpcError
from peercred_rpc.interfaces import AuditSink, CallContext, RpcServer, Stream
from peercred_rpc.methods import NO_RESPONSE, GrantForm, Method, NoResponse, Params, RequestMethod, StreamMethod
from peercred_rpc.protection import ProtectionError, protect_process
from peercred_rpc.values import Caller, GrantEntry, Grants, JsonValue

__all__ = [
    "NO_RESPONSE", "AuditSink", "CallContext", "Caller", "ClientClosed", "Failed", "GrantEntry", "GrantForm",
    "Grants", "GrantsLocation", "InvalidGrant", "InvalidParams", "JsonValue", "Limits", "Method", "NoResponse",
    "NotGranted", "Params", "ProtectionError", "RequestMethod", "RpcError", "RpcServer", "ServerBuilder",
    "ServerConfig", "Stream", "StreamMethod", "protect_process", "rpc_server",
]
