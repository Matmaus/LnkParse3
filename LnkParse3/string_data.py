import struct
import warnings
from struct import unpack

from LnkParse3.text_processor import TextProcessor


"""
STRING_DATA:
Zero or more optional StringData structures (section 2.4), which are used to
convey user interface and path identification information. The presence of
these structures is specified by bits (LinkFlags section 2.1.1) in the
ShellLinkHeader.
"""

# LNK File UI Character Limitation:
# Windows Explorer displays only 260 characters in the 'Target' field for LNK shortcuts,
# while the maximum length for a command line argument is 4096 characters. This technical
# limitation creates a discrepancy between what is visible in the UI and what may be
# present in the complete file. It allows to hide commands by inserting non-printable whitespace
# characters to pad the visible section of the LNK file.
#
# Reading only 260 characters is intentional and matches Windows, see PR #39. The declared
# character count is therefore sometimes larger than the number of characters read, which
# makes the following StringData structures misaligned compared to a spec-only parser. Such
# counts are reported in the 'over_limit_char_counts' dictionary so it is not mistaken for a
# parsing bug.

MAX_STRING_LENGTH = 260


class StringData:
    def __init__(self, lnk_file, indata=None, cp=None):
        self._raw = indata
        self._data = {}

        self._lnk_file = lnk_file
        self.text_processor = TextProcessor(cp=cp)

        start = 0
        over_limit_char_counts = {}
        try:
            if self._lnk_file.has_name():
                text, length, char_count = self.read(self._raw[start:], limit_length=True)
                self._data["description"] = text
                self._record_over_limit(over_limit_char_counts, "description", char_count)
                start += length

            if self._lnk_file.has_relative_path():
                text, length, char_count = self.read(self._raw[start:], limit_length=True)
                self._data["relative_path"] = text
                self._record_over_limit(over_limit_char_counts, "relative_path", char_count)
                start += length

            if self._lnk_file.has_working_dir():
                text, length, char_count = self.read(self._raw[start:], limit_length=True)
                self._data["working_directory"] = text
                self._record_over_limit(over_limit_char_counts, "working_directory", char_count)
                start += length

            if self._lnk_file.has_arguments():
                text, length, _ = self.read(self._raw[start:])
                self._data["command_line_arguments"] = text
                start += length

            if self._lnk_file.has_icon_location():
                text, length, _ = self.read(self._raw[start:])
                self._data["icon_location"] = text
                start += length
        except struct.error as e:
            warnings.warn(f"Error while parsing String data: {e!r}")

        if over_limit_char_counts:
            self._data["over_limit_char_counts"] = over_limit_char_counts

        self._size = start

    def size(self):
        return self._size

    def description(self):
        return self._data.get("description")

    def relative_path(self):
        return self._data.get("relative_path")

    def working_directory(self):
        return self._data.get("working_directory")

    def command_line_arguments(self):
        return self._data.get("command_line_arguments")

    def icon_location(self):
        return self._data.get("icon_location")

    def read(self, binary, limit_length=False):
        offset = 2
        char_count = unpack("<H", binary[0:offset])[0]
        length = min(char_count, MAX_STRING_LENGTH) if limit_length else char_count

        if self._lnk_file.is_unicode():
            self._read = self.text_processor.read_unicode_string
            length *= 2  # UTF-16
        else:
            self._read = self.text_processor.read_string

        text = self._read(binary[offset : offset + length])
        return text, offset + length, char_count

    def _record_over_limit(self, over_limit_char_counts, key, char_count):
        if char_count <= MAX_STRING_LENGTH:
            return

        over_limit_char_counts[key] = char_count
        warnings.warn(
            f"String data '{key}' declares {char_count} characters, "
            f"only the first {MAX_STRING_LENGTH} are read by design "
            f"(Windows Explorer limit)"
        )

    def as_dict(self):
        return {k: v for k, v in self._data.items() if v is not None}
