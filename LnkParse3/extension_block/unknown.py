from LnkParse3.extension_block.lnk_extension_block_base import LnkExtensionBlockBase


"""
Unknown extension block (0xBEEF????):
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
|                              Data                              |
|                              ? B                               |
------------------------------------------------------------------
"""


class UnknownExtensionBlock(LnkExtensionBlockBase):
    def as_dict(self):
        tmp = super().as_dict()
        tmp["data"] = self._data(8)
        return tmp
