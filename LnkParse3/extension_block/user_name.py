from LnkParse3.extension_block.lnk_extension_block_base import LnkExtensionBlockBase


"""
User name extension block (0xBEEF0006):
------------------------------------------------------------------
|                       <u_int16> ExtensionSize                  |
|                              2 B                               |
------------------------------------------------------------------
|                       <u_int16> Version                        |
|                              2 B                               |
------------------------------------------------------------------
|                  <u_int32> Signature == 0xBEEF0006             |
|                              4 B                               |
------------------------------------------------------------------
|                      <unicode_str> UserName                    |
|                              ? B                               |
------------------------------------------------------------------
|                          UnknownData                           |
|                              ? B                               |
------------------------------------------------------------------
"""


class UserNameExtensionBlock(LnkExtensionBlockBase):
    SIGNATURE = 0xBEEF0006

    def user_name(self):
        return self._unicode_string(8, self.size() - 2)

    def as_dict(self):
        tmp = super().as_dict()
        tmp["user_name"] = self.user_name()
        return tmp
