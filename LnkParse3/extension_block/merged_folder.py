from LnkParse3.extension_block.lnk_extension_block_base import LnkExtensionBlockBase


"""
Merged folder extension block (0xBEEF0000):
------------------------------------------------------------------
|                       <u_int16> ExtensionSize                  |
|                              2 B                               |
------------------------------------------------------------------
|                       <u_int16> Version                        |
|                              2 B                               |
------------------------------------------------------------------
|                  <u_int32> Signature == 0xBEEF0000             |
|                              4 B                               |
------------------------------------------------------------------
| Present if ExtensionSize == 14:                                |
|                       <u_int32> Unknown1                       |
|                              4 B                               |
------------------------------------------------------------------
| Present if ExtensionSize == 42:                                |
|                    <GUID> FolderTypeIdentifier                 |
|                             16 B                               |
------------------------------------------------------------------
|                          UnknownData                           |
|                              ? B                               |
------------------------------------------------------------------
"""


class MergedFolderExtensionBlock(LnkExtensionBlockBase):
    SIGNATURE = 0xBEEF0000

    def as_dict(self):
        tmp = super().as_dict()
        if self.size() == 14:
            tmp["unknown1"] = self._uint32(8)
        elif self.size() == 42:
            tmp["folder_type_identifier"] = self._guid(8)
        return tmp
