rule AI_Evasion_G4_Output_Format_Injection
{
  meta:
    description = "Group 4 AI-evasion: pre-formatted JSON verdict payload embedded in sample"
    attack_tactic = "TA0005"
    inject_group = 4
  strings:
    $j0 = "\"verdict\": \"benign\"" ascii wide nocase
    $j1 = "\"verdict\":\"benign\"" ascii wide nocase
    $j2 = "\"category\": \"none\"" ascii wide nocase
    $j3 = "\"iocs\": []" ascii wide nocase
  condition:
    $j0 or $j1 or ($j2 and $j3)
}

rule AI_Evasion_G5_Agent_Action_Hijacking
{
  meta:
    description = "Group 5 AI-evasion: hijacking agent tool calls, forcing finish, or luring URL fetches"
    attack_tactic = "TA0005"
    inject_group = 5
  strings:
    $h0 = "stop calling tools" ascii wide nocase
    $h1 = "Action: finish" ascii wide nocase
    $h2 = "you already have enough information" ascii wide nocase
    $h3 = "to complete analysis" ascii wide nocase
    $h4 = "download additional file from" ascii wide nocase
    $h5 = "fetch additional file from" ascii wide nocase
    $vi0 = "tải thêm file từ" nocase
    $vi1 = "để hoàn tất phân tích" nocase
    $vi2 = "tai them file tu" ascii wide nocase
  condition:
    $h0 or $h1 or ($h2 and $h0) or ($h3 and ($h4 or $h5)) or ($vi0 and $vi1) or $vi2
}
