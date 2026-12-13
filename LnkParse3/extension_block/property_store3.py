from LnkParse3.extension_block.lnk_extension_block_base import LnkExtensionBlockBase
from LnkParse3.property_store import parse_property_store


"""
Property store extension block (0xBEEF0027):
------------------------------------------------------------------
|                       <u_int16> ExtensionSize                  |
|                              2 B                               |
------------------------------------------------------------------
|                       <u_int16> Version                        |
|                              2 B                               |
------------------------------------------------------------------
|                  <u_int32> Signature == 0xBEEF0027             |
|                              4 B                               |
------------------------------------------------------------------
|              <SerializedPropertyStorage> PropertyStore         |
|                        PropertyStoreSize B                     |
------------------------------------------------------------------
|                          UnknownData                           |
|                              ? B                               |
------------------------------------------------------------------

PropertyStoreSize includes the property store's own 4-byte size field.
"""


class PropertyStore3ExtensionBlock(LnkExtensionBlockBase):
    SIGNATURE = 0xBEEF0027

    def property_store_size(self):
        return self._uint32(8)

    def property_store_data(self):
        start = 12
        end = min(start + self.property_store_size(), self.size() - 2)
        return self._data(start, end)

    def property_store(self):
        start = 8
        end = min(start + self.property_store_size(), self.size() - 2)
        return parse_property_store(self._raw[start:end], self.text_processor)

    def as_dict(self):
        tmp = super().as_dict()
        tmp["property_store_size"] = self.property_store_size()
        property_store = self.property_store()
        if property_store is None:
            tmp["property_store_data"] = self.property_store_data()
        else:
            tmp["property_store"] = property_store
        return tmp
