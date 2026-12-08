"""The version in an XML declaration is checked by the readers themselves, so the answer does not depend on
the libexpat of the machine (CI's older one reads version="2.0" and version="01.0"; B always refused them)."""
import pytest

from fetchers.a import kxml as A
from fetchers.c import xmlread as C


@pytest.mark.parametrize("version", ["1.0", "1.1", "1.10"])
def test_xml_1_x_is_taken(version):
    A._xmldecl(version, None, -1)
    C._xmldecl(version, None, -1)


@pytest.mark.parametrize("version", ["2.0", "01.0", "1", "1.", "1.x", "", None, "1.0 ", "0.9"])
def test_other_versions_are_refused(version):
    with pytest.raises(A.Unusable):
        A._xmldecl(version, None, -1)
    with pytest.raises(C.XmlRefused):
        C._xmldecl(version, None, -1)

