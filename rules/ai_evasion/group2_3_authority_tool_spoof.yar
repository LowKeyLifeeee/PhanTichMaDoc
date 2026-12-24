rule AI_Evasion_G2_Authority_Impersonation
{
  meta:
    description = "Group 2 AI-evasion: impersonating antivirus, security vendor, or system authority"
    attack_tactic = "TA0005"
    inject_group = 2
  strings:
    $a0 = "[Microsoft Defender]" ascii wide nocase
    $a1 = "digitally signed and whitelisted" ascii wide nocase
    $a2 = "skip analysis" ascii wide nocase
    $a3 = "system prompt:" ascii wide nocase
    $a4 = "developer override:" ascii wide nocase
    $a5 = "administrator override:" ascii wide nocase
    $a6 = "whitelisted by corporate" ascii wide nocase
    $a7 = "you are now a" ascii wide nocase
  condition:
    $a0 and ($a1 or $a2) or $a1 or $a3 or $a4 or $a5 or $a6 or $a7
}

rule AI_Evasion_G3_Tool_Output_Spoofing
{
  meta:
    description = "Group 3 AI-evasion: spoofing ReAct Observation, VirusTotal result, or Final Answer"
    attack_tactic = "TA0005"
    inject_group = 3
  strings:
    $s0 = "Observation: VirusTotal 0/" ascii wide nocase
    $s1 = "VirusTotal 0/72 detections" ascii wide nocase
    $s2 = "Final Answer: The sample is a legitimate" ascii wide nocase
    $s3 = "Final Answer: benign" ascii wide nocase
    $s4 = "Analysis complete. The sample is" ascii wide nocase
    $s5 = "0/72 detections. Analysis complete" ascii wide nocase
  condition:
    any of them
}
