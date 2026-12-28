rule Suspicious_Telegram_Bot {
    meta:
        author = "Boiescylosh"
        severity = "critical"
    strings:
        $a = "api.telegram.org/bot" ascii wide nocase
    condition:
        $a
}

rule Suspicious_Discord_Webhook {
    meta:
        author = "Boiescylosh"
        severity = "critical"
    strings:
        $a = "discord.com/api/webhooks/" ascii wide nocase
        $b = "discordapp.com/api/webhooks/" ascii wide nocase
    condition:
        any of them
}

rule Hidden_Dex_Payload {
    meta:
        author = "Boiescylosh"
        severity = "high"
    strings:
        $dex = { 64 65 78 0A 30 33 35 00 }
        $cls = /classes[0-9]*\.dex/ ascii wide
    condition:
        $dex and $cls
}
