# Comparaison avant / après

## Conditions de comparaison

| Élément | Avant | Après |
|---|---|---|
| Outil et version | Prowler 5.45.0 | Prowler 5.45.0 |
| Commande | `prowler aws -p prowler --output-formats csv json-ocsf html` | identique |
| Périmètre | un compte AWS personnel, 17 régions | identique |
| Date | 2026-10-19 | 2026-10-19 (après les 5 correctifs) |
| Accès | utilisateur en lecture seule | identique |

Le scan « avant » est le scan complet, sans filtre `--compliance`. Un scan antérieur limité au benchmark CIS (41 contrôles) a été écarté, parce que son périmètre n'était pas comparable.

## Résultats globaux

| | Avant | Après | Écart |
|---|---|---|---|
| Résultats évalués | 496 | 527 | +31 |
| FAIL | 332 | 295 | -37 |
| PASS | 155 | 223 | +68 |
| MANUAL | 9 | 9 | 0 |

## Échecs par sévérité

| Sévérité | Avant | Après | Écart |
|---|---|---|---|
| critical | 2 | 2 | 0 |
| high | 98 | 79 | -19 |
| medium | 124 | 119 | -5 |
| low | 108 | 95 | -13 |
| **Total** | **332** | **295** | **-37** |

## Contrôles résolus ou améliorés

| Contrôle | Sévérité | Avant → après | Correctif |
|---|---|---|---|
| `cloudtrail_multi_region_enabled` | high | 17 → 0 | trail multi-région |
| `cloudtrail_multi_region_enabled_logging_management_events` | low | 17 → 0 | trail multi-région |
| `ec2_networkacl_allow_ingress_any_port` | high | 2 → 0 | NACL par défaut |
| `ec2_networkacl_allow_ingress_tcp_port_22` | medium | 2 → 0 | NACL par défaut |
| `ec2_networkacl_allow_ingress_tcp_port_3389` | medium | 2 → 0 | NACL par défaut |
| `iam_password_policy_minimum_length_14` | medium | 1 → 0 | politique de mots de passe |
| `iam_password_policy_reuse_24` | medium | 1 → 0 | politique de mots de passe |
| `iam_password_policy_uppercase` | medium | 1 → 0 | politique de mots de passe |
| `iam_password_policy_lowercase` | low | 1 → 0 | politique de mots de passe |
| `iam_password_policy_number` | medium | 1 → 0 | politique de mots de passe |
| `iam_password_policy_symbol` | medium | 1 → 0 | politique de mots de passe |
| `accessanalyzer_enabled` | low | 17 → 15 | Access Analyzer dans 2 régions sur 17 (risque accepté pour les 15 autres) |
| `cloudtrail_bedrock_logging_enabled` | medium | 1 → 0 | effet indirect : la trail existe désormais |
| `iam_user_access_not_stale_to_bedrock` | medium | 2 → 1 | non causé par un correctif ; cause non vérifiée |
| `iam_user_access_not_stale_to_sagemaker` | medium | 1 → 0 | non causé par un correctif ; cause non vérifiée |

Le blocage d'accès public S3 au niveau du compte ne figure pas dans ce tableau : Prowler ne l'évaluait pas faute de bucket. C'est un gain préventif, non mesuré.

## Nouveaux constats apparus après les correctifs

Créer une trail et son bucket a fait apparaître 14 constats sur ces nouvelles ressources (7 medium, 7 low). Ils expliquent pourquoi le nombre de résultats évalués passe de 496 à 527, et pourquoi les `medium` baissent moins que prévu.

| Constat | Sévérité | Décision |
|---|---|---|
| `s3_bucket_kms_encryption`, `cloudtrail_kms_encryption_enabled` | medium | recommander : chiffrement par clé KMS (clé payante) |
| `s3_bucket_no_mfa_delete`, `cloudtrail_bucket_requires_mfa_delete` | medium | recommander : MFA delete exige le compte root |
| `s3_bucket_server_access_logging_enabled`, `cloudtrail_logs_s3_bucket_access_logging_enabled` | medium | recommander : journaux d'accès du bucket de logs |
| `macie_is_enabled` | medium | recommander : service payant |
| `cloudtrail_cloudwatch_logging_enabled`, `cloudtrail_insights_exist` | low | recommander : coût de CloudWatch Logs et d'Insights |
| `cloudtrail_s3_dataevents_read_enabled`, `cloudtrail_s3_dataevents_write_enabled` | low | recommander : événements de données payants |
| `s3_bucket_object_lock`, `s3_bucket_cross_region_replication`, `s3_bucket_event_notifications_enabled` | low | accepter le risque : sans objet pour un bucket de logs à 30 jours |

## Risques résiduels

État au moment du scan « après » (2026-10-19). Des actions manuelles ont suivi le 2026-11-30 (MFA de l'utilisateur administrateur, désactivation de ses clés d'accès) : voir la section 9 de [report.md](report.md). Sans nouveau scan, les chiffres de cette page sont inchangés.

- Les 2 constats `critical` restent inchangés par choix : MFA matériel du compte root et privilèges d'administration de l'utilisateur administrateur. Ils touchent l'accès de l'auditeur et sont des actions manuelles.
- Les constats `high` restants portent surtout sur des services payants non activés (GuardDuty, Security Hub, Config) et sur l'identité (MFA, clés d'accès).
- Access Analyzer reste désactivé dans 15 régions sur 17.
- Les 15 alarmes CloudWatch, les services Bedrock et SageMaker et les contrôles d'organisation restent des recommandations.
