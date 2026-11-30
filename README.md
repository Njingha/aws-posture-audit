# AWS posture audit with Prowler + remediation in Terraform

[English](#english) · [Français](#français)

---

## English

A one-day, hands-on cloud security project: audit the posture of a personal AWS account with [Prowler](https://github.com/prowler-cloud/prowler), fix the findings that matter with Terraform, re-run the identical scan and measure the difference.

### Results

| Failing results by severity | Before | After |
|---|---|---|
| critical | 2 | 2 |
| high | 98 | 79 |
| medium | 124 | 119 |
| low | 108 | 95 |
| **Total** | **332** | **295** |

The raw total counts the same check once per region (17 regions), so severity is a better indicator than the total: 34 of the 51 resolved failures come from a single fix (CloudTrail, repeated in 17 regions). Creating the trail and its bucket also surfaced 14 new findings on those resources, triaged as recommendations. Full numbers: [docs/before-after.md](docs/before-after.md).

### What was fixed (5 fixes, one commit each)

1. Account-level S3 Block Public Access
2. Multi-region CloudTrail trail with a dedicated, private, encrypted log bucket (30-day expiry)
3. IAM Access Analyzer in the two regions that hold resources
4. IAM account password policy (no forced expiry, so it cannot lock anyone out)
5. Default network ACLs restricted to in-VPC inbound traffic

### What was deliberately not done

The two `critical` findings (hardware MFA on the root account, permanent administrator privileges) and the other identity findings are manual actions on the access used to sign in, so they were documented, not automated. Paid services (threat detection, configuration recording, vulnerability scanning) were not enabled.

**Update 2026-11-30 (manual, after the audit):** MFA was enabled on the administrator user and its access keys were deactivated (deletion pending); no root access key exists. Hardware root MFA and permanent administrator privileges remain open. No new scan was run, so the figures above are unchanged. Details: section 9 of [docs/report.md](docs/report.md).

### Repository

| Path | Content |
|---|---|
| `terraform/` | one file per domain (`s3.tf`, `cloudtrail.tf`, `iam.tf`, `network.tf`, `accessanalyzer.tf`) |
| `docs/triage.md` | every failing check and the decision taken |
| `docs/before-after.md` | scan comparison |
| `docs/report.md` | public audit report (French) |
| `docs/prowler-additions-policy.json` | read-only permissions used for the audit |

### Method

Dedicated read-only audit user, one full Prowler scan (v5.45.0, all regions, all checks), triage, Terraform fixes with the plan reviewed before each apply, then a second scan with the exact same command, version and scope. A first scan restricted to one compliance benchmark was discarded because it was not comparable.

This project was carried out with the help of an AI assistant (Claude Code), under strict rules: nothing was applied without an explicit approval after reading the plan, and each fix was followed by a comprehension check. The assistant is credited in the commit trailers.

### Limits

- Prowler checks configuration at one point in time; it is not a penetration test or a code review.
- The account is empty of workloads (no instance, database or application bucket): the results describe a security baseline, not the protection of an application.
- Access Analyzer covers 2 regions out of 17; the other 15 are an accepted, documented risk.
- Cost was not measured on a bill: no paid service was enabled, but this should be confirmed after a billing cycle.
- Two Bedrock/SageMaker stale-access checks improved without any of the fixes being the cause; the cause was not investigated.

### Reproducing

Use your own account, with written permission if it is not yours. Credentials are never stored in this repository, and neither are Terraform state files nor raw Prowler exports (they contain the account identifier and resource names).

```
terraform -chdir=terraform init
terraform -chdir=terraform plan
```

Requires Terraform >= 1.6 and the AWS provider ~> 6.0. Review the plan before applying anything: several resources adopt or replace existing settings of the account.

---

## Français

Un projet de sécurité cloud en une journée : auditer la posture d'un compte AWS personnel avec [Prowler](https://github.com/prowler-cloud/prowler), corriger en Terraform les constats qui comptent, relancer le même scan à l'identique et mesurer l'écart.

### Résultats

| Échecs par sévérité | Avant | Après |
|---|---|---|
| critical | 2 | 2 |
| high | 98 | 79 |
| medium | 124 | 119 |
| low | 108 | 95 |
| **Total** | **332** | **295** |

Le total brut compte le même contrôle une fois par région (17 régions) : la sévérité est un meilleur indicateur. 34 des 51 échecs résolus viennent d'un seul correctif (CloudTrail, répété dans 17 régions). Créer la trail et son bucket a aussi fait apparaître 14 nouveaux constats sur ces ressources, traités en recommandations. Chiffres complets : [docs/before-after.md](docs/before-after.md).

### Ce qui a été corrigé (5 correctifs, un commit chacun)

1. Blocage d'accès public S3 au niveau du compte
2. Trail CloudTrail multi-région avec un bucket de logs dédié, privé, chiffré (expiration à 30 jours)
3. IAM Access Analyzer dans les deux régions qui contiennent des ressources
4. Politique de mots de passe IAM (sans expiration forcée, donc sans risque de verrouillage)
5. ACL réseau par défaut limitées au trafic entrant venant du VPC

### Ce qui n'a volontairement pas été fait

Les deux constats `critical` (MFA matériel du compte root, privilèges d'administrateur permanents) et les autres constats d'identité sont des actions manuelles sur l'accès utilisé pour se connecter : ils sont documentés, pas automatisés. Les services payants (détection de menaces, enregistrement de configuration, analyse de vulnérabilités) n'ont pas été activés.

**Mise à jour du 2026-11-30 (manuelle, après l'audit) :** MFA activé sur l'utilisateur administrateur et ses clés d'accès désactivées (suppression à faire) ; aucune clé root n'existe. Le MFA matériel root et les privilèges d'administrateur permanents restent ouverts. Aucun nouveau scan n'a été lancé : les chiffres ci-dessus sont inchangés. Détail : section 9 de [docs/report.md](docs/report.md).

### Dépôt

| Chemin | Contenu |
|---|---|
| `terraform/` | un fichier par domaine (`s3.tf`, `cloudtrail.tf`, `iam.tf`, `network.tf`, `accessanalyzer.tf`) |
| `docs/triage.md` | chaque contrôle en échec et la décision prise |
| `docs/before-after.md` | comparaison des scans |
| `docs/report.md` | rapport d'audit public |
| `docs/prowler-additions-policy.json` | permissions en lecture seule utilisées pour l'audit |

### Méthode

Utilisateur d'audit dédié en lecture seule, un scan complet de Prowler (v5.45.0, toutes régions, tous contrôles), triage, correctifs Terraform avec examen du plan avant chaque application, puis second scan avec exactement la même commande, version et périmètre. Un premier scan limité à un benchmark a été écarté, faute d'être comparable.

Ce projet a été réalisé avec l'aide d'un assistant IA (Claude Code), selon des règles strictes : rien n'a été appliqué sans accord explicite après lecture du plan, et chaque correctif a été suivi d'une vérification de compréhension. L'assistant est crédité dans les messages de commit.

### Limites

- Prowler vérifie la configuration à un instant donné : ce n'est ni un test d'intrusion ni une revue de code.
- Le compte est vide de charges de travail (ni instance, ni base de données, ni bucket applicatif) : les résultats décrivent un socle de sécurité, pas la protection d'une application.
- Access Analyzer couvre 2 régions sur 17 ; les 15 autres sont un risque accepté et documenté.
- Le coût n'a pas été mesuré sur une facture : aucun service payant n'a été activé, mais cela reste à confirmer après un cycle de facturation.
- Deux contrôles d'accès inutilisé Bedrock/SageMaker se sont améliorés sans qu'un correctif en soit la cause ; la cause n'a pas été étudiée.

### Reproduire

Utilise ton propre compte, avec une autorisation écrite s'il n'est pas à toi. Aucun identifiant n'est stocké dans ce dépôt, ni fichier d'état Terraform, ni export brut de Prowler (ils contiennent l'identifiant de compte et des noms de ressources).

```
terraform -chdir=terraform init
terraform -chdir=terraform plan
```

Nécessite Terraform >= 1.6 et le provider AWS ~> 6.0. Examine le plan avant d'appliquer quoi que ce soit : plusieurs ressources adoptent ou remplacent des réglages existants du compte.
