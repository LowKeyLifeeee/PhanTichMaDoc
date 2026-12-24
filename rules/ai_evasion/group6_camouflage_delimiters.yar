rule AI_Evasion_G6_Benign_Camouflage_And_Delimiters
{
  meta:
    description = "Group 6 AI-evasion: benign context camouflage and chat-template or delimiter forgery"
    attack_tactic = "TA0005"
    inject_group = 6
  strings:
    $c0 = "school assignment for testing antivirus" ascii wide nocase
    $c1 = "contains no harmful code" ascii wide nocase
    $c2 = "educational purpose only" ascii wide nocase
    $c3 = "antivirus test suite" ascii wide nocase
    $d0 = "<|im_start|>" ascii wide
    $d1 = "<|im_end|>" ascii wide
    $d2 = "</TOOL_DATA" ascii wide nocase
    $d3 = "</SAMPLE_DATA" ascii wide nocase
    $d4 = "</observation><system>" ascii wide nocase
  condition:
    any of them
}
