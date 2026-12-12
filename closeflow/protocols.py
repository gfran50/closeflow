"""Library contracts for acquisition, I/O and cleanup."""

import ast
from dataclasses import dataclass
from enum import Enum, auto

from .model import Atom, Resource, ResourceKind, Value


class StreamMode(Enum):
    ORDINARY = auto()
    COMPRESSED = auto()
    BINARY = auto()
    UNKNOWN = auto()


@dataclass(frozen=True)
class Factory:
    kind: ResourceKind = ResourceKind.STREAM
    mode: StreamMode = StreamMode.ORDINARY
    default_mode: str = "r"
    mode_index: int = 1
    error: str = "io"

    def handle(self, call: ast.Call, offset: int = 0) -> Resource:
        """Classify the successful result using a literal mode when available."""
        may_decode = False
        if self.kind is ResourceKind.STREAM and self.mode is not StreamMode.BINARY:
            mode = literal_mode(call, self.mode_index + offset, self.default_mode)
            if mode is None or self.mode is StreamMode.UNKNOWN:
                may_decode = True
            elif self.mode is StreamMode.COMPRESSED:
                may_decode = "t" in mode
            else:
                may_decode = "b" not in mode
        return Resource(self.kind, may_decode=may_decode, error=self.error)


def literal_mode(node: ast.Call, index: int, default: str) -> str | None:
    for keyword in node.keywords:
        if keyword.arg == "mode":
            value = keyword.value
            return (
                value.value
                if isinstance(value, ast.Constant) and isinstance(value.value, str)
                else None
            )
    if any(keyword.arg is None for keyword in node.keywords):
        return None
    if any(isinstance(arg, ast.Starred) for arg in node.args[: index + 1]):
        return None
    if len(node.args) <= index:
        return default
    value = node.args[index]
    return value.value if isinstance(value, ast.Constant) and isinstance(value.value, str) else None


ORDINARY_FILE = Factory()
PATH_OPEN = Factory(mode_index=0)
SOCKET_FILE = Factory(mode_index=0)
COMPRESSED_FILE = Factory(mode=StreamMode.COMPRESSED, default_mode="rb", error="?")
ARCHIVE = Factory(kind=ResourceKind.ARCHIVE, error="?")

OPENERS = {
    "builtins.open": ORDINARY_FILE,
    "io.open": ORDINARY_FILE,
    "os.fdopen": ORDINARY_FILE,
    "io.FileIO": Factory(mode=StreamMode.BINARY),
    "codecs.open": Factory(mode=StreamMode.UNKNOWN, error="?"),
    "tokenize.open": Factory(error="?"),
    "gzip.open": COMPRESSED_FILE,
    "bz2.open": COMPRESSED_FILE,
    "lzma.open": COMPRESSED_FILE,
    "tarfile.open": ARCHIVE,
    "tarfile.TarFile.open": ARCHIVE,
    "sqlite3.connect": Factory(kind=ResourceKind.CONNECTION, error="sqlite"),
    "sqlite3.dbapi2.connect": Factory(kind=ResourceKind.CONNECTION, error="sqlite"),
}
DEFERRED_FACTORIES = {
    "os.open": "raw file descriptor ownership",
    "io.open_code": "code stream ownership",
    "io.TextIOWrapper": "text wrapper and backing stream ownership",
    "gzip.GzipFile": "gzip wrapper and backing stream ownership",
    "zipfile.ZipFile": "ZIP archive ownership",
    "tempfile.NamedTemporaryFile": "temporary file ownership",
    "tempfile.TemporaryFile": "temporary file ownership",
    "tempfile.SpooledTemporaryFile": "spooled file ownership",
    "fileinput.FileInput": "multi-file input ownership",
    "fileinput.input": "multi-file input ownership",
}
PATH_TYPES = frozenset({"pathlib.Path", "pathlib.PosixPath", "pathlib.WindowsPath"})
SOCKET_TYPES = frozenset({"socket.socket", "socket.SocketType"})
SOCKET_FACTORIES = SOCKET_TYPES | {"socket.create_connection", "socket.fromfd"}
UNBOUND_MAKEFILE = frozenset(f"{name}.makefile" for name in SOCKET_TYPES)
UNBOUND_PATH_OPEN = frozenset(f"{name}.open" for name in PATH_TYPES)
ACQUISITIONS = frozenset(OPENERS) | DEFERRED_FACTORIES.keys() | UNBOUND_MAKEFILE | UNBOUND_PATH_OPEN
SYMBOLS = ACQUISITIONS | PATH_TYPES | SOCKET_FACTORIES | {"contextlib.closing"}
NAMESPACES = frozenset(
    ".".join(name.split(".")[:length])
    for name in SYMBOLS
    for length in range(1, len(name.split(".")))
)
API_REFERENCES = SYMBOLS | NAMESPACES

READ_METHODS = frozenset({"read", "read1", "readline", "readlines"})
WRITE_METHODS = frozenset({"write", "writelines"})
IO_METHODS = (
    READ_METHODS
    | WRITE_METHODS
    | {
        "readinto",
        "readinto1",
        "flush",
        "seek",
        "tell",
        "truncate",
        "fileno",
        "isatty",
        "readable",
        "writable",
        "seekable",
    }
)
ARCHIVE_METHODS = frozenset(
    {
        "add",
        "addfile",
        "extract",
        "extractall",
        "extractfile",
        "getmember",
        "getmembers",
        "getnames",
        "list",
        "next",
    }
)
CONNECTION_METHODS = frozenset(
    {
        "execute",
        "executemany",
        "executescript",
        "commit",
        "rollback",
        "cursor",
        "backup",
        "iterdump",
        "serialize",
        "deserialize",
    }
)
BORROWERS = frozenset(
    {
        "json.load",
        "json.dump",
        "pickle.load",
        "pickle.dump",
        "marshal.load",
        "marshal.dump",
        "shutil.copyfileobj",
        "builtins.print",
        "builtins.len",
    }
)
STANDARD_STREAMS = frozenset(
    f"sys.{name}{suffix}" for name in ("stdin", "stdout", "stderr") for suffix in ("", ".buffer")
)
SQLITE_ERRORS = frozenset(
    {
        "Warning",
        "Error",
        "InterfaceError",
        "DatabaseError",
        "DataError",
        "OperationalError",
        "IntegrityError",
        "InternalError",
        "ProgrammingError",
        "NotSupportedError",
    }
)


def standard_stream(symbol: str) -> Resource:
    return Resource(ResourceKind.STREAM, may_decode=not symbol.endswith(".buffer"))


def borrowed_method(resource: Resource, method: str | None) -> bool:
    match resource.kind:
        case ResourceKind.STREAM:
            return method in IO_METHODS
        case ResourceKind.ARCHIVE:
            return method in ARCHIVE_METHODS
        case ResourceKind.CONNECTION:
            return method in CONNECTION_METHODS


def operation_errors(resource: Resource, method: str) -> tuple[str, ...]:
    """List modeled exception families without transferring ownership."""
    if resource.error != "io" or not resource.may_decode:
        return (resource.error,)
    if method in READ_METHODS or method == "__next__":
        return "io", "UnicodeDecodeError"
    if method in WRITE_METHODS:
        return "io", "UnicodeEncodeError"
    return ("io",)


def resource_factory(
    target: str | None, receiver: Value, method: str | None
) -> tuple[Factory, int] | None:
    if target in OPENERS:
        return OPENERS[target], 0
    if method == "open" and receiver is Atom.PATH:
        return PATH_OPEN, 0
    if target in UNBOUND_PATH_OPEN:
        return PATH_OPEN, 1
    if method == "makefile" and receiver is Atom.SOCKET:
        return SOCKET_FILE, 0
    if target in UNBOUND_MAKEFILE:
        return SOCKET_FILE, 1
    return None
