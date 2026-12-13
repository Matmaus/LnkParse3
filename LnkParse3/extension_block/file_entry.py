from struct import unpack

from LnkParse3.decorators import dostime
from LnkParse3.extension_block.lnk_extension_block_base import LnkExtensionBlockBase


"""
File entry extension block (signature 0xBEEF0004):
------------------------------------------------------------------
|                       <u_int16> ExtensionSize                  |
|                              2 B                               |
------------------------------------------------------------------
|                       <u_int16> Version                        |
|                              2 B                               |
------------------------------------------------------------------
|                  <u_int32> Signature == 0xBEEF0004             |
|                              4 B                               |
------------------------------------------------------------------
|                 <dos_timestamp> CreationTime                   |
|                              4 B                               |
------------------------------------------------------------------
|                  <dos_timestamp> AccessTime                    |
|                              4 B                               |
------------------------------------------------------------------
|                    <u_int16> LongNameOffset                    |
|                              2 B                               |
------------------------------------------------------------------
| Present if Version >= 7:                                       |
|   <u_int16> Unknown            <u_int64> FileReference         |
|   <u_int64> Unknown                                            |
------------------------------------------------------------------
|                   <u_int16> LocalizedNameOffset                |
|                              2 B                               |
------------------------------------------------------------------
| Present if Version >= 9: <u_int32> Unknown                     |
| Present if Version >= 8: <u_int32> Unknown                     |
------------------------------------------------------------------
|              <unicode_str> LongName (null-terminated)          |
|                              ? B                               |
------------------------------------------------------------------
|    <str/unicode_str> LocalizedName (null-terminated, optional) |
|                              ? B                               |
------------------------------------------------------------------
|                 <u_int16> FirstExtensionBlockOffset            |
|                              2 B                               |
------------------------------------------------------------------
"""


class FileEntryExtensionBlock(LnkExtensionBlockBase):
    SIGNATURE = 0xBEEF0004

    # Extension block version -> long name offset from the start of the block.
    LONG_NAME_OFFSETS = {
        3: 0x14,  # Windows XP/2003
        7: 0x26,  # Windows Vista
        8: 0x2A,  # Windows 2008/7/8.0
        9: 0x2E,  # Windows 8.1/10
    }

    @dostime
    def creation_time(self):
        start, end = 8, 12
        return self._raw[start:end]

    @dostime
    def access_time(self):
        start, end = 12, 16
        return self._raw[start:end]

    def long_name_offset(self):
        start, end = 16, 18
        return unpack("<H", self._raw[start:end])[0]

    def file_reference(self):
        if self.version() < 7:
            return None

        start, end = 0x14, 0x1C
        binary = self._raw[start:end]
        if len(binary) < 8 or binary == bytes(8):
            return None

        return {
            "mft_entry_index": int.from_bytes(binary[0:6], "little"),
            "sequence_number": unpack("<H", binary[6:8])[0],
        }

    def localized_name_offset(self):
        start = 0x24 if self.version() >= 7 else 0x12
        end = start + 2
        return unpack("<H", self._raw[start:end])[0]

    def long_name(self):
        expected_offset = self.LONG_NAME_OFFSETS.get(self.version())
        start = self.long_name_offset()
        if expected_offset is None or start != expected_offset:
            return None

        end = self.size() - 2
        if start >= end:
            return None
        return self.text_processor.read_unicode_string(self._raw[start:end])

    def localized_name(self):
        start = self.localized_name_offset()
        if start == 0:
            return None

        end = self.size() - 2
        if start >= end:
            return None

        binary = self._raw[start:end]
        if self.version() >= 7:
            return self.text_processor.read_unicode_string(binary)
        return self.text_processor.read_string(binary)

    def first_extension_block_offset(self):
        start, end = self.size() - 2, self.size()
        return unpack("<H", self._raw[start:end])[0]

    def as_dict(self):
        tmp = super().as_dict()
        tmp["creation_time"] = self.creation_time()
        tmp["access_time"] = self.access_time()
        tmp["long_name_offset"] = self.long_name_offset()
        tmp["file_reference"] = self.file_reference()
        tmp["localized_name_offset"] = self.localized_name_offset()
        tmp["long_name"] = self.long_name()
        tmp["localized_name"] = self.localized_name()
        tmp["first_extension_block_offset"] = self.first_extension_block_offset()
        return tmp
