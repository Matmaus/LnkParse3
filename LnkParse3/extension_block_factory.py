from struct import unpack

from LnkParse3.extension_block.file_entry import FileEntryExtensionBlock
from LnkParse3.extension_block.folder_type import FolderTypeExtensionBlock
from LnkParse3.extension_block.merged_folder import MergedFolderExtensionBlock
from LnkParse3.extension_block.property_store import PropertyStoreExtensionBlock
from LnkParse3.extension_block.property_store2 import PropertyStore2ExtensionBlock
from LnkParse3.extension_block.property_store3 import PropertyStore3ExtensionBlock
from LnkParse3.extension_block.shell_folder import ShellFolderExtensionBlock
from LnkParse3.extension_block.unknown import UnknownExtensionBlock
from LnkParse3.extension_block.user_name import UserNameExtensionBlock


class ExtensionBlockFactory:
    EXTENSION_BLOCK_SIGNATURES = {
        0xBEEF0000: MergedFolderExtensionBlock,
        0xBEEF0003: ShellFolderExtensionBlock,
        0xBEEF0004: FileEntryExtensionBlock,
        0xBEEF0006: UserNameExtensionBlock,
        0xBEEF0010: PropertyStoreExtensionBlock,
        0xBEEF0019: FolderTypeExtensionBlock,
        0xBEEF0021: PropertyStore2ExtensionBlock,
        0xBEEF0027: PropertyStore3ExtensionBlock,
    }

    def __init__(self, indata=None):
        self._raw = indata

    def signature(self):
        return unpack("<I", self._raw[4:8])[0]

    def extension_block(self, cp=None):
        if len(self._raw) < 10:
            return None

        signature = self.signature()
        if signature >> 16 != 0xBEEF:
            return None

        block_class = self.EXTENSION_BLOCK_SIGNATURES.get(signature, UnknownExtensionBlock)
        return block_class(indata=self._raw, cp=cp)
