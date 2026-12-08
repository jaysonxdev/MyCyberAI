rule HarmlessAttendedReadonlyRule {
    meta:
        description = "Harmless attended read-only rule for MyCyberAI"
    strings:
        $text = "MYCYBERAI_READONLY_FIXTURE_OK"
    condition:
        $text
}
