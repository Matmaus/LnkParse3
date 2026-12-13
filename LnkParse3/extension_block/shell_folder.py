from LnkParse3.extension_block.lnk_extension_block_base import LnkExtensionBlockBase


"""
Shell folder extension block (0xBEEF0003):
------------------------------------------------------------------
|                       <u_int16> ExtensionSize                  |
|                              2 B                               |
------------------------------------------------------------------
|                       <u_int16> Version                        |
|                              2 B                               |
------------------------------------------------------------------
|                  <u_int32> Signature == 0xBEEF0003             |
|                              4 B                               |
------------------------------------------------------------------
|                   <GUID> ShellFolderIdentifier                 |
|                             16 B                               |
------------------------------------------------------------------
|                  <u_int16> FirstExtensionBlockOffset           |
|                              2 B                               |
------------------------------------------------------------------
"""


class ShellFolderExtensionBlock(LnkExtensionBlockBase):
    SIGNATURE = 0xBEEF0003

    def shell_folder_identifier(self):
        return self._guid(8)

    def as_dict(self):
        tmp = super().as_dict()
        tmp["shell_folder_identifier"] = self.shell_folder_identifier()
        tmp["first_extension_block_offset"] = self.first_extension_block_offset()
        return tmp
