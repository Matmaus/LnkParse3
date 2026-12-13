from struct import unpack

from LnkParse3.extra.lnk_extra_base import LnkExtraBase
from LnkParse3.property_store import PropertyType
from LnkParse3.property_store import SerializedPropertyStorage
from LnkParse3.property_store import SerializedPropertyValueIntegerName
from LnkParse3.property_store import SerializedPropertyValueStringName
from LnkParse3.property_store import TypedPropertyValue


__all__ = [
    "Metadata",
    "PropertyType",
    "SerializedPropertyStorage",
    "SerializedPropertyValueIntegerName",
    "SerializedPropertyValueStringName",
    "TypedPropertyValue",
]


"""
------------------------------------------------------------------
|     0-7b     |     8-15b     |     16-23b     |     24-31b     |
------------------------------------------------------------------
|              <u_int32> BlockSize >= 0x0000000C                 |
------------------------------------------------------------------
|            <u_int32> BlockSignature == 0xA0000009              |
------------------------------------------------------------------
|                     <u_int32> StoreSize                        |
------------------------------------------------------------------
|       <vector<SerilaizedPropertyStorage>> PropertyStore        |
|                             ? B                                |
------------------------------------------------------------------
"""


class Metadata(LnkExtraBase):
    def name(self):
        return "METADATA_PROPERTIES_BLOCK"

    def store_size(self):
        start, end = 4, 8
        return unpack("<I", self._raw[start:end])[0]

    def property_store(self):
        start = 8
        result = []

        while True:
            storage = SerializedPropertyStorage(self._raw[start:], self.text_processor)
            if hex(storage.storage_size()) == hex(0x0):
                break

            result.append(storage)
            start += storage.storage_size()

        return result

    def as_dict(self):
        tmp = super().as_dict()
        tmp["property_store"] = [storage.as_dict() for storage in self.property_store()]
        return tmp
