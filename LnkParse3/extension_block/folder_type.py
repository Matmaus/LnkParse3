from LnkParse3.extension_block.lnk_extension_block_base import LnkExtensionBlockBase


"""
Folder type extension block (0xBEEF0019):
------------------------------------------------------------------
|                       <u_int16> ExtensionSize                  |
|                              2 B                               |
------------------------------------------------------------------
|                       <u_int16> Version                        |
|                              2 B                               |
------------------------------------------------------------------
|                  <u_int32> Signature == 0xBEEF0019             |
|                              4 B                               |
------------------------------------------------------------------
|                    <GUID> FolderTypeIdentifier                 |
|                             16 B                               |
------------------------------------------------------------------
|                          UnknownData                           |
|                              ? B                               |
------------------------------------------------------------------
"""


class FolderTypeExtensionBlock(LnkExtensionBlockBase):
    SIGNATURE = 0xBEEF0019

    def as_dict(self):
        tmp = super().as_dict()
        tmp["folder_type_identifier"] = self._guid(8)
        return tmp
