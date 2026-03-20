# tests/test_scanners/test_registry.py

from dbsec.scanners.registry import SCANNER_REGISTRY, SCANNER_DISPLAY_ORDER
from dbsec.scanners.base import AbstractScanner


class TestScannerRegistry:

    def test_all_expected_scanners_registered(self):
        expected = {"ssl", "privs", "rls", "audit", "password", "network"}
        assert expected == set(SCANNER_REGISTRY.keys())

    def test_all_classes_inherit_abstract_scanner(self):
        for name, cls in SCANNER_REGISTRY.items():
            assert issubclass(cls, AbstractScanner), (
                f"Scanner {name!r} no hereda AbstractScanner"
            )

    def test_display_order_covers_all_scanners(self):
        assert set(SCANNER_DISPLAY_ORDER) == set(SCANNER_REGISTRY.keys())

    def test_scanner_name_matches_registry_key(self):
        for key, cls in SCANNER_REGISTRY.items():
            assert cls.NAME == key, (
                f"SCANNER_REGISTRY key {key!r} no coincide con cls.NAME {cls.NAME!r}"
            )

    def test_all_scanners_have_display_name(self):
        for name, cls in SCANNER_REGISTRY.items():
            assert cls.DISPLAY_NAME, f"Scanner {name!r} sin DISPLAY_NAME"

    def test_all_scanners_have_description(self):
        for name, cls in SCANNER_REGISTRY.items():
            assert cls.DESCRIPTION, f"Scanner {name!r} sin DESCRIPTION"

    def test_all_scanners_have_supported_engines(self):
        for name, cls in SCANNER_REGISTRY.items():
            assert len(cls.SUPPORTED_ENGINES) > 0, (
                f"Scanner {name!r} sin SUPPORTED_ENGINES"
            )
