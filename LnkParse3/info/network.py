from struct import unpack

from LnkParse3.lnk_info import LnkInfo


"""
------------------------------------------------------------------
|     0-7b     |     8-15b     |     16-23b     |     24-31b     |
------------------------------------------------------------------
|           <u_int32> CommonNetworkRelativeLinkSize              |
------------------------------------------------------------------
|           <flags> CommonNetworkRelativeLinkFlags               |
------------------------------------------------------------------
|                   <u_int32> NetNameOffset                      |
------------------------------------------------------------------
|                  <u_int32> DeviceNameOffset                    |
------------------------------------------------------------------
|                <u_int32> NetworkProviderType                   |
------------------------------------------------------------------
|          <u_int32> NetNameOffsetUnicode (optional)             |
------------------------------------------------------------------
|         <u_int32> DeviceNameOffsetUnicode (optional)           |
------------------------------------------------------------------
|                       <str> NetName                            |
|                            ? B                                 |
------------------------------------------------------------------
|                     <str> DeviceName                           |
|                            ? B                                 |
------------------------------------------------------------------
|          <unicode_str> NetNameUnicode (optional)               |
|                            ? B                                 |
------------------------------------------------------------------
|         <unicode_str> DeviceNameUnicode (optional)             |
|                            ? B                                 |
------------------------------------------------------------------
"""


class Network(LnkInfo):
    # The keys have the format of `r_network_provider_type`.
    NETWORK_PROVIDER_TYPES = {
        # Used by Windows shares, but only listed in winnetwk.h
        "0x20000": "WNNC_NET_LANMAN",
        "0x1a0000": "WNNC_NET_AVID",
        "0x1b0000": "WNNC_NET_DOCUSPACE",
        "0x1c0000": "WNNC_NET_MANGOSOFT",
        "0x1d0000": "WNNC_NET_SERNET",
        "0x1e0000": "WNNC_NET_RIVERFRONT1",
        "0x1f0000": "WNNC_NET_RIVERFRONT2",
        "0x200000": "WNNC_NET_DECORB",
        "0x210000": "WNNC_NET_PROTSTOR",
        "0x220000": "WNNC_NET_FJ_REDIR",
        "0x230000": "WNNC_NET_DISTINCT",
        "0x240000": "WNNC_NET_TWINS",
        "0x250000": "WNNC_NET_RDR2SAMPLE",
        "0x260000": "WNNC_NET_CSC",
        "0x270000": "WNNC_NET_3IN1",
        "0x290000": "WNNC_NET_EXTENDNET",
        "0x2a0000": "WNNC_NET_STAC",
        "0x2b0000": "WNNC_NET_FOXBAT",
        "0x2c0000": "WNNC_NET_YAHOO",
        "0x2d0000": "WNNC_NET_EXIFS",
        "0x2e0000": "WNNC_NET_DAV",
        "0x2f0000": "WNNC_NET_KNOWARE",
        "0x300000": "WNNC_NET_OBJECT_DIRE",
        "0x310000": "WNNC_NET_MASFAX",
        "0x320000": "WNNC_NET_HOB_NFS",
        "0x330000": "WNNC_NET_SHIVA",
        "0x340000": "WNNC_NET_IBMAL",
        "0x350000": "WNNC_NET_LOCK",
        "0x360000": "WNNC_NET_TERMSRV",
        "0x370000": "WNNC_NET_SRT",
        "0x380000": "WNNC_NET_QUINCY",
        "0x390000": "WNNC_NET_OPENAFS",
        "0x3a0000": "WNNC_NET_AVID1",
        "0x3b0000": "WNNC_NET_DFS",
        "0x3c0000": "WNNC_NET_KWNP",
        "0x3d0000": "WNNC_NET_ZENWORKS",
        "0x3e0000": "WNNC_NET_DRIVEONWEB",
        "0x3f0000": "WNNC_NET_VMWARE",
        "0x400000": "WNNC_NET_RSFX",
        "0x410000": "WNNC_NET_MFILES",
        "0x420000": "WNNC_NET_MS_NFS",
        "0x430000": "WNNC_NET_GOOGLE",
    }

    def location(self):
        return "Network"

    def common_network_relative_link_size(self):
        start = self.common_network_relative_link_offset()
        end = start + 4
        return unpack("<I", self._raw[start:end])[0]

    def common_network_relative_link_flags(self):
        start = self.common_network_relative_link_offset() + 4
        end = start + 4
        return unpack("<I", self._raw[start:end])[0]

    def net_name_offset(self):
        start = self.common_network_relative_link_offset() + 8
        end = start + 4
        return unpack("<I", self._raw[start:end])[0]

    def device_name_offset(self):
        start = self.common_network_relative_link_offset() + 12
        end = start + 4
        return unpack("<I", self._raw[start:end])[0]

    def r_network_provider_type(self):
        start = self.common_network_relative_link_offset() + 16
        end = start + 4
        provider_type = unpack("<I", self._raw[start:end])[0]
        return hex(provider_type)

    def network_provider_type(self):
        # TODO: explain
        if not self.common_network_relative_link_flags() & 0x0002:
            return None
        if self.r_network_provider_type() not in self.NETWORK_PROVIDER_TYPES:
            return None
        return self.NETWORK_PROVIDER_TYPES[self.r_network_provider_type()]

    def net_name_offset_unicode(self):
        if self.net_name_offset() <= 20:
            return None
        start = self.common_network_relative_link_offset() + 20
        end = start + 4
        return unpack("<I", self._raw[start:end])[0]

    def net_name_unicode(self):
        if self.net_name_offset() <= 20:
            return None

        start = self.common_network_relative_link_offset()
        start += self.net_name_offset_unicode()

        binary = self._raw[start:]
        text = self.text_processor.read_unicode_string(binary)
        return text

    def device_name_offset_unicode(self):
        if self.net_name_offset() <= 20:
            return None
        start = self.common_network_relative_link_offset() + 24
        end = start + 4
        return unpack("<I", self._raw[start:end])[0]

    def device_name_unicode(self):
        if self.net_name_offset() <= 20:
            return None

        start = self.common_network_relative_link_offset()
        start += self.device_name_offset_unicode()

        binary = self._raw[start:]
        text = self.text_processor.read_unicode_string(binary)
        return text

    def net_name(self):
        if self.net_name_offset() > 20:
            return None

        start = self.common_network_relative_link_offset()
        start += self.net_name_offset()

        binary = self._raw[start:]
        text = self.text_processor.read_string(binary)
        return text

    def device_name(self):
        if self.net_name_offset() > 20:
            return None

        start = self.common_network_relative_link_offset()
        start += self.device_name_offset()

        binary = self._raw[start:]
        text = self.text_processor.read_string(binary)
        return text
