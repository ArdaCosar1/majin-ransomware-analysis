// Majinahanashi / MAJIN fidye yazılımı — kamuya açık örnekten (Triage 261014-ll8srsbs4r), Aralık 2026

rule Majin_Encryptor_Windows
{
    meta:
        description = "MAJIN Windows şifreleyicisi: alt bilgi dizgisi, gömülü base64 CryptoAPI açık anahtarı, servis ve EDR susturma modülleri"
        date = "2026-12-10"
    strings:
        $m1 = "ENCRYPTEDAES256!SCT2" ascii
        $m2 = "Global\\majinahanashi_Mutex" ascii wide
        $m3 = "majinSvc" ascii
        $m4 = "  [stripe " ascii
        $m5 = "majinahanashi WFP" wide
        $m6 = "MSFT_NetQosPolicySettingData" ascii wide
        $k  = "BgIAAACkAABSU0Ex" ascii        // base64: PUBLICKEYBLOB, RSA1
        $n  = "MAJIN group" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and $m1 and ($k or 2 of ($m2, $m3, $m4, $m5, $m6, $n))
}

rule Majin_Encrypted_File
{
    meta:
        description = "MAJIN ile şifrelenmiş dosya: son 16 bayt ENCRYPTEDAES256!, öncesinde 256 baytlık RSA bloğu"
    strings:
        $m = "ENCRYPTEDAES256!"
    condition:
        filesize > 272 and $m at (filesize - 16)
}

rule Majin_EDR_Network_Silencer
{
    meta:
        description = "EDR ajanlarını WFP filtreleri ve QoS (8 bit/sn) ile ağdan koparan MAJIN modülü"
    strings:
        $w1 = "majinahanashi WFP" wide
        $w2 = "majinahanashi Net Filter" wide
        $q1 = "MSFT_NetQosPolicySettingData" ascii wide
        $q2 = "ThrottleRateAction" wide
        $q3 = "AppPathNameMatchCondition" wide
        $f1 = "FwpmFilterAdd0" ascii
        $f2 = "FwpmProviderAdd0" ascii
        $e1 = "MsSense.exe" ascii wide
        $e2 = "SentinelAgent.exe" ascii wide
        $e3 = "CSFalconService.exe" ascii wide
    condition:
        uint16(0) == 0x5A4D and (1 of ($w*) or (all of ($q*) and 1 of ($f*))) and 2 of ($e*)
}
