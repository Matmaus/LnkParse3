from LnkParse3.extension_block.lnk_extension_block_base import LnkExtensionBlockBase
from LnkParse3.property_store import parse_property_store


"""
Property store extension block (0xBEEF0021):
------------------------------------------------------------------
|                       <u_int16> ExtensionSize                  |
|                              2 B                               |
------------------------------------------------------------------
|                       <u_int16> Version                        |
|                              2 B                               |
------------------------------------------------------------------
|                  <u_int32> Signature == 0xBEEF0021             |
|                              4 B                               |
------------------------------------------------------------------
|              <SerializedPropertyStorage> PropertyStore         |
|                              ? B                               |
------------------------------------------------------------------
|                          UnknownData                           |
|                              ? B                               |
------------------------------------------------------------------
"""


class PropertyStore2ExtensionBlock(LnkExtensionBlockBase):
    SIGNATURE = 0xBEEF0021

    def property_store(self):
        return parse_property_store(self._raw[8 : self.size() - 4], self.text_processor)

    def as_dict(self):
        tmp = super().as_dict()
        property_store = self.property_store()
        if property_store is None:
            tmp["property_store_data"] = self._data(8, self.size() - 4)
        else:
            tmp["property_store"] = property_store
        return tmp
