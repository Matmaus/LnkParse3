from struct import unpack

from LnkParse3.text_processor import TextProcessor
from LnkParse3.utils import parse_dostime
from LnkParse3.utils import parse_filetime
from LnkParse3.utils import parse_uuid


"""
Common extension block header:
------------------------------------------------------------------
|                       <u_int16> ExtensionSize                  |
|                              2 B                               |
------------------------------------------------------------------
|                       <u_int16> Version                        |
|                              2 B                               |
------------------------------------------------------------------
|                       <u_int32> Signature                      |
|                              4 B                               |
------------------------------------------------------------------
"""


class LnkExtensionBlockBase:
    def __init__(self, indata=None, cp=None):
        self._raw = indata
        self.cp = cp
        self.text_processor = TextProcessor(cp=cp)

    def size(self):
        start, end = 0, 2
        return unpack("<H", self._raw[start:end])[0]

    def version(self):
        start, end = 2, 4
        return unpack("<H", self._raw[start:end])[0]

    def signature(self):
        start, end = 4, 8
        return unpack("<I", self._raw[start:end])[0]

    def first_extension_block_offset(self):
        start, end = self.size() - 2, self.size()
        return unpack("<H", self._raw[start:end])[0]

    def _uint16(self, offset):
        return unpack("<H", self._raw[offset : offset + 2])[0]

    def _uint32(self, offset):
        return unpack("<I", self._raw[offset : offset + 4])[0]

    def _uint64(self, offset):
        return unpack("<Q", self._raw[offset : offset + 8])[0]

    def _guid(self, offset):
        return parse_uuid(self._raw[offset : offset + 16])

    def _dostime(self, offset):
        return parse_dostime(self._raw[offset : offset + 4])

    def _filetime(self, offset):
        return parse_filetime(self._raw[offset : offset + 8])

    def _unicode_string_end(self, start, end):
        for offset in range(start, end - 1, 2):
            if self._raw[offset : offset + 2] == b"\x00\x00":
                return offset + 2
        return end

    def _unicode_string(self, offset, end=None):
        end = self.size() if end is None else end
        return self.text_processor.read_unicode_string(self._raw[offset:end])

    def _string(self, offset, end=None):
        end = self.size() if end is None else end
        return self.text_processor.read_string(self._raw[offset:end])

    def _data(self, start, end=None):
        end = self.size() if end is None else end
        return self._raw[start:end].hex(" ")

    def as_dict(self):
        return {
            "size": self.size(),
            "version": self.version(),
            "signature": f"0x{self.signature():08X}",
        }
