# Triage des constats — audit de posture AWS

## Contexte du scan

| Élément | Valeur |
|---|---|
| Outil | Prowler 5.45.0 |
| Périmètre | un compte AWS personnel, 17 régions |
| Accès | utilisateur en lecture seule (`SecurityAudit`, `ViewOnlyAccess` + politique complémentaire sans écriture) |
| Date du scan « avant » | 2026-10-19 |
| Commande | `prowler aws -p prowler --output-formats csv json-ocsf html` (aucun filtre `--compliance`) |
| Résultat | 496 résultats, 103 contrôles uniques : 332 FAIL, 155 PASS, 9 MANUAL |
| Sévérité des FAIL | critical 2, high 98, medium 124, low 108 |

Remarque de lecture : un même contrôle est répété dans chacune des 17 régions. Le nombre de résultats surestime donc le nombre de problèmes distincts.

Un premier scan limité au benchmark CIS 7.0 (41 contrôles) a été écarté comme référence « avant » : son périmètre était plus étroit que celui du scan final.

Le compte ne contient aucun bucket S3, volume EBS ni instance EC2. Les contrôles qui portent sur ces ressources ne produisent donc aucun constat.

## Règles de décision

- **Corriger** : gratuit ou quasi, réalisable en Terraform, sans toucher à l'accès de l'auditeur.
- **Corriger après accord** : touche une ressource existante ; plan montré et accord explicite avant `apply`.
- **Action manuelle** : concerne l'identité de l'auditeur ou le compte root ; documentée dans le rapport, jamais contournée.
- **Recommander** : service payant ou hors budget de la journée.
- **Accepter le risque** : sans objet pour ce compte.

## 1. À corriger en Terraform

| Constat | Service | Sévérité | Portée | Effort | Coût | Décision |
|---|---|---|---|---|---|---|
| `cloudtrail_multi_region_enabled` | cloudtrail | high | 17 régions | moyen | quasi nul | Corriger : une trail multi-région, événements de gestion, validation d'intégrité des logs, bucket S3 dédié (expiration 30 jours) |
| `cloudtrail_multi_region_enabled_logging_management_events` | cloudtrail | low | 17 régions | inclus | nul | Corriger (même trail) |
| Blocage d'accès public S3 au niveau du compte (non signalé : aucun bucket) | s3 | préventif | compte | faible | nul | Corriger avant de créer le bucket CloudTrail |
| `ec2_networkacl_allow_ingress_any_port` | ec2 | high | 2 régions | faible | nul | Corriger après accord, après vérification des ressources qui dépendent de la NACL |
| `ec2_networkacl_allow_ingress_tcp_port_22` | ec2 | medium | 2 régions | inclus | nul | Corriger après accord (même correctif) |
| `ec2_networkacl_allow_ingress_tcp_port_3389` | ec2 | medium | 2 régions | inclus | nul | Corriger après accord (même correctif) |
| `iam_password_policy_minimum_length_14` | iam | medium | compte | faible | nul | Corriger après accord (modifie une politique de compte) |
| `iam_password_policy_reuse_24` | iam | medium | compte | inclus | nul | Corriger après accord (même ressource) |
| `iam_password_policy_uppercase`, `_lowercase`, `_number`, `_symbol` | iam | medium / low | compte | inclus | nul | Corriger après accord (même ressource) |
| `accessanalyzer_enabled` | accessanalyzer | low | 17 régions | faible | nul (analyseur d'accès externe) | Corriger dans les régions où il existe des ressources ; autres régions : risque accepté et documenté |

Points d'attention :
- `iam_password_policy_expires_passwords_within_90_days_or_less` est volontairement laissé de côté : une expiration forcée peut compliquer la connexion de l'auditeur. Décision : recommander.
- Les fonctions payantes d'Access Analyzer (accès inutilisé, vérifications de politiques personnalisées) ne sont pas activées.

## 2. Actions manuelles (identité de l'auditeur et compte root)

Ces constats touchent l'accès utilisé pour se connecter. Ils ne sont pas corrigés par Terraform.

| Constat | Sévérité | Action recommandée |
|---|---|---|
| `iam_root_hardware_mfa_enabled` | critical | MFA matériel sur le compte root (achat d'une clé physique) ; à défaut, MFA virtuel |
| `iam_aws_attached_policy_no_administrative_privileges` | critical | Remplacer l'administrateur permanent par un rôle d'administration à moindre privilège |
| `iam_user_mfa_enabled_console_access` | high | Activer le MFA sur l'utilisateur administrateur |
| `iam_administrator_access_with_mfa` | high | Même action |
| `iam_user_hardware_mfa_enabled` | high | Clé matérielle sur les utilisateurs concernés |
| `iam_group_administrator_access_policy` | high | Revoir les groupes ayant un accès administrateur |
| `iam_avoid_root_usage` | high | Ne pas utiliser le compte root au quotidien |
| `iam_user_with_temporary_credentials` | high | Préférer des identifiants temporaires. Le constat inclut la clé temporaire de l'utilisateur d'audit : elle disparaît quand cette clé est supprimée en fin de journée |
| `iam_rotate_access_key_90_days` | medium | Rotation manuelle : créer, tester, puis supprimer l'ancienne clé |
| `iam_user_two_active_access_key`, `iam_user_no_setup_initial_access_key` | medium | Revue manuelle des clés |

## 3. À recommander (payant ou hors périmètre de la journée)

| Constat | Service | Portée | Motif |
|---|---|---|---|
| `guardduty_is_enabled`, `guardduty_delegated_admin_enabled_all_regions` | guardduty | 17 régions | service payant |
| `securityhub_enabled`, `securityhub_delegated_admin_enabled_all_regions` | securityhub | 17 régions | service payant |
| `config_recorder_all_regions_enabled`, `config_delegated_admin_and_org_aggregator_all_regions` | config | 17 régions + organisation | service payant |
| `inspector2_is_enabled` | inspector2 | 17 régions | service payant |
| 15 contrôles `cloudwatch_log_metric_filter_*` / `cloudwatch_changes_*` | cloudwatch | compte | demandent CloudTrail vers CloudWatch Logs et des alarmes (coût d'ingestion et d'alarmes) |
| `iam_password_policy_expires_passwords_within_90_days_or_less` | iam | compte | risque de complication d'accès pour l'auditeur |
| `account_maintain_different_contact_details_to_security_billing_and_operations` | account | compte | action manuelle gratuite dans la console, à documenter |
| `ec2_securitygroup_from_launch_wizard`, `ec2_securitygroup_not_used` | ec2 | 2 régions | supprimer des groupes existants : à inspecter avant décision |
| `drs_job_exist` | drs | 17 régions | reprise après sinistre, hors périmètre |
| `backup_reportplans_exist`, `ssmincidents_enabled_with_plans`, `trustedadvisor_premium_support_plan_subscribed` | backup / ssmincidents / trustedadvisor | compte | fonctions payantes ou hors besoin |
| `organizations_*` (4 contrôles) | organizations | compte | compte non rattaché à une organisation |

### Charges IA (Bedrock, SageMaker)

98 résultats en échec concernent Bedrock et SageMaker : journalisation d'invocation, garde-fous, registre et surveillance des modèles, accès inutilisés. Ce sont des mesures de gouvernance absentes, pas des ressources exposées : le compte n'en utilise pas. Décision : recommander, avec une section dédiée dans le rapport.

| Constat | Portée |
|---|---|
| `bedrock_model_invocation_logging_enabled`, `bedrock_guardrails_configured` | 17 régions |
| `bedrock_prompt_management_exists` | 13 régions |
| `cloudtrail_bedrock_logging_enabled` | compte |
| `sagemaker_clarify_exists`, `sagemaker_models_monitor_enabled`, `sagemaker_models_registry_in_use` | 17 régions |
| `iam_role_access_not_stale_to_bedrock`, `iam_user_access_not_stale_to_bedrock`, `iam_user_access_not_stale_to_sagemaker` | compte |

## 4. Risque accepté

| Constat | Motif |
|---|---|
| `iam_check_saml_providers_sts` | pas de SSO, sans objet |
| `iam_support_role_created` | rôle de support non nécessaire |
| `iam_securityaudit_role_created` | l'audit passe par un utilisateur temporaire, pas par un rôle durable |
| `vpc_different_regions`, `organizations_tags_policies_enabled_and_attached` | sans objet pour un compte personnel |

## Bilan de la sélection

- Correctifs Terraform : 5 (trail, blocage public S3, NACL, politique de mots de passe, Access Analyzer), pour environ 12 contrôles uniques.
- Aucune modification de l'utilisateur administrateur, de ses clés, de son MFA ni du compte root.
- Aucun service payant activé.
