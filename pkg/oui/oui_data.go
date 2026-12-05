package oui

// extraOUIs extends the built-in OUI table with widely observed networking,
// server, cloud, virtualization, IoT, and endpoint hardware vendors.
var extraOUIs = map[string]string{
	// Raspberry Pi Foundation
	"B827EB": "Raspberry Pi", "DCA632": "Raspberry Pi", "E45F01": "Raspberry Pi",
	"28CDC1": "Raspberry Pi", "D83ADD": "Raspberry Pi", "2CCF67": "Raspberry Pi",
	// Ubiquiti
	"00156D": "Ubiquiti", "002722": "Ubiquiti", "0418D6": "Ubiquiti",
	"18E829": "Ubiquiti", "245A4C": "Ubiquiti", "24A43C": "Ubiquiti",
	"44D9E7": "Ubiquiti", "687251": "Ubiquiti", "7483C2": "Ubiquiti",
	"788A20": "Ubiquiti", "802AA8": "Ubiquiti", "B4FBE4": "Ubiquiti",
	"D021F9": "Ubiquiti", "DC9FDB": "Ubiquiti", "E063DA": "Ubiquiti",
	"F09FC2": "Ubiquiti", "FC ECDA": "Ubiquiti", "FCECDA": "Ubiquiti",
	// MikroTik
	"000C42": "MikroTik", "085531": "MikroTik", "18FD74": "MikroTik",
	"2CC81B": "MikroTik", "488F5A": "MikroTik", "4C5E0C": "MikroTik",
	"64D154": "MikroTik", "6C3B6B": "MikroTik", "744D28": "MikroTik",
	"B869F4": "MikroTik", "CC2DE0": "MikroTik", "D4CA6D": "MikroTik",
	"DC2C6E": "MikroTik", "E48D8C": "MikroTik",
	// Cisco / Meraki
	"000142": "Cisco", "000196": "Cisco", "0002B9": "Cisco", "00036B": "Cisco",
	"00049A": "Cisco", "00062A": "Cisco", "00070D": "Cisco", "00097C": "Cisco",
	"000BBE": "Cisco", "000D28": "Cisco", "000F23": "Cisco", "001120": "Cisco",
	"0012DA": "Cisco", "0014A8": "Cisco", "0018BA": "Cisco", "001BD4": "Cisco",
	"001DE5": "Cisco", "0021A0": "Cisco", "002304": "Cisco", "0024C4": "Cisco",
	"00180A": "Cisco Meraki", "0C8DDB": "Cisco Meraki", "881544": "Cisco Meraki",
	"AC17C8": "Cisco Meraki", "E0553D": "Cisco Meraki",
	// Juniper / Arista / Palo Alto / Fortinet
	"000585": "Juniper", "0010DB": "Juniper", "00121E": "Juniper", "0014F6": "Juniper",
	"0019E2": "Juniper", "002159": "Juniper", "28C0DA": "Juniper", "50C58D": "Juniper",
	"001C73": "Arista", "28993A": "Arista", "444CA8": "Arista", "7483EF": "Arista",
	"001B17": "Palo Alto Networks", "7C5758": "Palo Alto Networks", "B40C25": "Palo Alto Networks",
	"00090F": "Fortinet", "085B0E": "Fortinet", "704CA5": "Fortinet", "906CAC": "Fortinet",
	// Netgear / TP-Link / ASUS / Linksys / Synology
	"00095B": "Netgear", "000FB5": "Netgear", "00146C": "Netgear", "001E2A": "Netgear",
	"204E7F": "Netgear", "28C68E": "Netgear", "A040A0": "Netgear", "C03F0E": "Netgear",
	"002719": "TP-Link", "14CC20": "TP-Link", "18A6F7": "TP-Link", "30B5C2": "TP-Link",
	"50C7BF": "TP-Link", "60E327": "TP-Link", "98DED0": "TP-Link", "B04E26": "TP-Link",
	"C025E9": "TP-Link", "D80D17": "TP-Link", "E894F6": "TP-Link", "F4F26D": "TP-Link",
	"0011D8": "ASUSTek", "001FC6": "ASUSTek", "04D4C4": "ASUSTek", "1C872C": "ASUSTek",
	"2C56DC": "ASUSTek", "38D547": "ASUSTek", "50465D": "ASUSTek", "AC9E17": "ASUSTek",
	"001132": "Synology", "9009D0": "Synology",
	// Intel / Realtek / Broadcom / Mellanox / NVIDIA / Supermicro
	"0002B3": "Intel", "000347": "Intel", "0007E9": "Intel", "000E0C": "Intel",
	"001111": "Intel", "001320": "Intel", "001676": "Intel", "0019D1": "Intel",
	"001CC0": "Intel", "001E67": "Intel", "00215C": "Intel", "0024D7": "Intel",
	"340286": "Intel", "4851B7": "Intel", "6805CA": "Intel", "7C7A91": "Intel",
	"8086F2": "Intel", "8C8D28": "Intel", "A0369F": "Intel", "B49691": "Intel",
	"000AEB": "Realtek", "00E04D": "Realtek", "52544C": "Realtek", "74DA38": "Realtek",
	"001018": "Broadcom", "000AF7": "Broadcom", "B499BA": "Broadcom",
	"0002C9": "Mellanox/NVIDIA", "0C42A1": "Mellanox/NVIDIA", "1C34DA": "Mellanox/NVIDIA",
	"248A07": "Mellanox/NVIDIA", "506B4B": "Mellanox/NVIDIA", "7CFE90": "Mellanox/NVIDIA",
	"98039B": "Mellanox/NVIDIA", "B8CEF6": "Mellanox/NVIDIA", "E41D2D": "Mellanox/NVIDIA",
	"002590": "Supermicro", "003048": "Supermicro", "0CC47A": "Supermicro",
	"3CECEF": "Supermicro", "AC1F6B": "Supermicro",
	// HPE / Dell / Lenovo / IBM
	"000802": "HPE", "00110A": "HPE", "001438": "HPE", "0017A4": "HPE",
	"001CC4": "HPE", "00215A": "HPE", "0025B3": "HPE", "1C98EC": "HPE",
	"3C4A92": "HPE", "6C3BE5": "HPE", "9457A5": "HPE", "D4C9EF": "HPE",
	"00065B": "Dell", "000BDB": "Dell", "001143": "Dell", "001422": "Dell",
	"002170": "Dell", "141877": "Dell", "180373": "Dell", "24B6FD": "Dell",
	"3417EB": "Dell", "549F35": "Dell", "782BCB": "Dell", "842B2B": "Dell",
	"90B11C": "Dell", "A4BADB": "Dell", "B083FE": "Dell", "D4BE D9": "Dell",
	"D4BED9": "Dell", "F01FAF": "Dell", "F8B156": "Dell",
	"00096B": "Lenovo/IBM", "001125": "Lenovo/IBM", "00145E": "Lenovo/IBM",
	"00215E": "Lenovo/IBM", "28D244": "Lenovo", "54EE75": "Lenovo",
	"68F728": "Lenovo", "98FA9B": "Lenovo", "C85B76": "Lenovo",
	// Apple / Samsung / Google / Amazon / Microsoft
	"000393": "Apple", "000A95": "Apple", "001451": "Apple", "0016CB": "Apple",
	"0017F2": "Apple", "001EC2": "Apple", "002500": "Apple", "0026BB": "Apple",
	"040CCE": "Apple", "10DDB1": "Apple", "18E7F4": "Apple", "28CFE9": "Apple",
	"38C986": "Apple", "40B395": "Apple", "5C95AE": "Apple", "68A86D": "Apple",
	"7C6D62": "Apple", "8C8590": "Apple", "9801A7": "Apple", "A8667F": "Apple",
	"B8E856": "Apple", "C82A14": "Apple", "D023DB": "Apple", "E0ACCB": "Apple",
	"F0DBE2": "Apple",
	"0000F0": "Samsung", "001247": "Samsung", "001632": "Samsung", "001A8A": "Samsung",
	"002119": "Samsung", "002637": "Samsung", "101DC0": "Samsung", "28BAB5": "Samsung",
	"3423BA": "Samsung", "50CCF8": "Samsung", "78471D": "Samsung", "94350A": "Samsung",
	"B407F9": "Samsung", "D022BE": "Samsung", "F47B5E": "Samsung",
	"001A12": "Google", "1C1AC0": "Google", "546009": "Google", "94EB2C": "Google",
	"A47733": "Google", "D86C63": "Google", "F4F5D8": "Google",
	"00FC8B": "Amazon", "0C47C9": "Amazon", "18742E": "Amazon", "34D270": "Amazon",
	"40B4CD": "Amazon", "50DCE7": "Amazon", "6837E9": "Amazon", "74C246": "Amazon",
	"84D6D0": "Amazon", "A002DC": "Amazon", "B47C9C": "Amazon", "F0272D": "Amazon",
	"000D3A": "Microsoft (Azure)", "00125A": "Microsoft", "0017FA": "Microsoft",
	"0050F2": "Microsoft", "281878": "Microsoft", "6045BD": "Microsoft",
	"7C1E52": "Microsoft", "985FD3": "Microsoft", "C83F26": "Microsoft",
	// IoT / Espressif / Cloud & Virtualization
	"18FE34": "Espressif", "240AC4": "Espressif", "30AEA4": "Espressif",
	"5CCF7F": "Espressif", "84CCA8": "Espressif", "A4CF12": "Espressif",
	"B4E62D": "Espressif", "CC50E3": "Espressif", "ECFAB4": "Espressif",
	"00163E": "Xen", "000F4B": "Oracle/Virtual", "0242AC": "Docker",
	"060000": "AWS EC2", "0A0027": "VirtualBox", "BC2411": "Proxmox",
}

func init() {
	for k, v := range extraOUIs {
		clean := normalize(k)
		if len(clean) == 6 {
			if _, exists := table[clean]; !exists {
				table[clean] = v
			}
		}
	}
}
