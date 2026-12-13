from LnkParse3.extension_block.lnk_extension_block_base import LnkExtensionBlockBase
from LnkParse3.property_store import parse_property_store


"""
Property store extension block (0xBEEF0010):
------------------------------------------------------------------
|                       <u_int16> ExtensionSize                  |
|                              2 B                               |
------------------------------------------------------------------
|                       <u_int16> Version                        |
|                              2 B                               |
------------------------------------------------------------------
|                  <u_int32> Signature == 0xBEEF0010             |
|                              4 B                               |
------------------------------------------------------------------
|                       <u_int32> Unknown1                       |
|                              4 B                               |
------------------------------------------------------------------
|                       <u_int32> DataSize                       |
|                              4 B                               |
------------------------------------------------------------------
|              <SerializedPropertyStorage> PropertyStore         |
|                              ? B                               |
------------------------------------------------------------------
|                          UnknownData                           |
|                              ? B                               |
------------------------------------------------------------------

DataSize likely spans PropertyStore and UnknownData.
"""


class PropertyStoreExtensionBlock(LnkExtensionBlockBase):
    SIGNATURE = 0xBEEF0010

    def data_size(self):
        return self._uint32(12)

    def _property_store_end(self):
        return min(16 + self.data_size(), self.size())

    def property_store_data(self):
        return self._data(16, self._property_store_end())

    def property_store(self):
        return parse_property_store(
            self._raw[16 : self._property_store_end()],
            self.text_processor,
        )

    def as_dict(self):
        tmp = super().as_dict()
        tmp["unknown1"] = self._uint32(8)
        tmp["data_size"] = self.data_size()

        property_store = self.property_store()
        if property_store is None:
            tmp["property_store_data"] = self.property_store_data()
        else:
            tmp["property_store"] = property_store

        return tmp
