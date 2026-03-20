# src/dbsec/connectors/__init__.py
#
# Los imports de MySQLConnector y PostgreSQLConnector son lazy para no
# romper el proceso si los drivers de BD no están instalados.

from .base import AbstractConnector
from .factory import ConnectorFactory

__all__ = [
    "AbstractConnector",
    "ConnectorFactory",
    "MySQLConnector",
    "PostgreSQLConnector",
]


def __getattr__(name: str):
    if name == "MySQLConnector":
        from .mysql import MySQLConnector
        return MySQLConnector
    if name == "PostgreSQLConnector":
        from .postgres import PostgreSQLConnector
        return PostgreSQLConnector
    raise AttributeError(f"module 'dbsec.connectors' has no attribute {name!r}")
