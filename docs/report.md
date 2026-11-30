# Audit de posture AWS et remédiation — rapport

# Auditeur Njingha

**Date :** 2026-10-19 · **Outil :** Prowler 5.45.0 · **Remédiation :** Terraform
**Version publique :** aucun identifiant de compte, ARN ou nom de ressource n'y figure.

## Résumé

Un audit de posture a été réalisé sur un compte AWS personnel, avec un outil open source de référence, suivi de la correction de 5 points en infrastructure-as-code et d'un second scan identique. Les échecs de sévérité **high** passent de 98 à 79, et le total de 332 à 295. Les deux constats **critical** (MFA matériel du compte root et privilèges d'administration permanents) restent ouverts : ce sont des actions manuelles sur les comptes d'accès, volontairement non automatisées. Le reste est surtout composé de services payants (détection de menaces, conformité) à décider avec le propriétaire du compte.

## 1. Périmètre

- **Inclus :** un compte AWS personnel, 17 régions, les services évalués par Prowler (identité, journalisation, réseau, stockage, services d'IA).
- **Exclu :** tout autre compte, les applications, les données stockées, un test d'intrusion, l'analyse du code.
- **Autorisation :** le compte appartient à l'auditeur. Pour une mission client, une autorisation écrite est un préalable.

## 2. Méthode

| Étape          | Détail                                                                                                                                                                                                                    |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Accès          | un utilisateur dédié, sans accès console, en lecture seule (politiques gérées `SecurityAudit` et `ViewOnlyAccess`, plus une politique complémentaire de Prowler dont l'action d'écriture vers Security Hub a été retirée) |
| Scan « avant » | `prowler aws -p prowler --output-formats csv json-ocsf html`, toutes régions, tous contrôles                                                                                                                              |
| Triage         | chaque contrôle classé : corriger, corriger après accord, action manuelle, recommander, accepter le risque                                                                                                                |
| Remédiation    | Terraform, un fichier par domaine, un commit par correctif, plan examiné avant chaque application                                                                                                                         |
| Scan « après » | commande, version et périmètre strictement identiques                                                                                                                                                                     |

**Précaution de méthode.** Un premier scan limité au benchmark CIS (41 contrôles sur 663) a été écarté comme référence « avant » : comparé à un second scan complet, il aurait fait croire à une dégradation. Une comparaison n'est honnête que si l'outil, la version, les options et le périmètre sont les mêmes.

**Lecture des chiffres.** Un même contrôle est évalué dans chacune des 17 régions. Le total brut compte donc plusieurs fois le même problème : les deux tiers des échecs résolus (34 sur 51) viennent d'un seul correctif, la journalisation, répétée dans 17 régions. La sévérité et le type de problème sont de meilleurs indicateurs que le total.

## 3. Résultats avant / après

| Sévérité (échecs) | Avant   | Après   | Écart   |
| ----------------- | ------- | ------- | ------- |
| critical          | 2       | 2       | 0       |
| high              | 98      | 79      | -19     |
| medium            | 124     | 119     | -5      |
| low               | 108     | 95      | -13     |
| **Total**         | **332** | **295** | **-37** |

Les contrôles réussis passent de 155 à 223. Le nombre de résultats évalués passe de 496 à 527 : créer une trail et son bucket a fait apparaître 14 nouveaux constats (7 medium, 7 low) sur ces ressources, tous traités en recommandations (section 6). C'est pourquoi les `medium` baissent de 5 alors que 12 ont été résolus.

## 4. Correctifs appliqués

| #   | Correctif                                                                                                                                       | Contrôles résolus                                                                        | Risque et mesure de précaution                                                                                                                                |
| --- | ----------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | **Blocage d'accès public S3 au niveau du compte**                                                                                               | préventif, non mesuré (aucun bucket n'existait)                                          | aucun bucket concerné. À lever volontairement pour publier un site statique                                                                                   |
| 2   | **Trail CloudTrail multi-région**, événements de gestion, validation d'intégrité des logs, bucket dédié privé, chiffré, logs expirés à 30 jours | `cloudtrail_multi_region_enabled` et `..._logging_management_events` (17 régions chacun) | politique de bucket limitée au service CloudTrail et à cette trail, accès non chiffré refusé ; événements de données (payants) non activés                    |
| 3   | **IAM Access Analyzer** (analyseur d'accès externe, gratuit)                                                                                    | `accessanalyzer_enabled` : 17 → 15                                                       | activé dans les 2 régions qui contiennent des ressources ; 15 régions restent hors couverture (risque accepté)                                                |
| 4   | **Politique de mots de passe IAM** : 14 caractères, majuscule, minuscule, chiffre, symbole, historique de 24                                    | 6 contrôles `iam_password_policy_*`                                                      | ne s'applique qu'aux mots de passe futurs ; pas d'expiration forcée et changement autorisé pour l'utilisateur, donc pas de risque de verrouillage             |
| 5   | **ACL réseau par défaut** : trafic entrant limité au VPC (fin de l'ouverture à Internet sur tous les ports, dont SSH et RDP)                    | 3 contrôles `ec2_networkacl_*` dans 2 régions                                            | vérifié avant : aucune instance ni interface réseau. Une ACL ne retient pas l'état des connexions : une future charge de travail doit aller dans un VPC dédié |

Aucun correctif n'a modifié l'utilisateur administrateur, ses clés, son MFA ni le compte root. Chaque application a été vérifiée par lecture directe de l'état dans AWS.

## 5. Risques résiduels

| Risque                                                                                                            | Sévérité      | Pourquoi il reste                                                                           |
| ----------------------------------------------------------------------------------------------------------------- | ------------- | ------------------------------------------------------------------------------------------- |
| MFA matériel du compte root absent                                                                                | critical      | nécessite une clé physique, action manuelle                                                 |
| Privilèges d'administration permanents sur l'utilisateur principal                                                | critical      | à remplacer par un rôle d'administration à moindre privilège ; touche l'accès de l'auditeur |
| MFA absent sur l'utilisateur administrateur, clé d'accès de plus de 90 jours                                      | high / medium | actions manuelles, avec création et test de la nouvelle clé avant suppression de l'ancienne |
| Détection de menaces, agrégation de conformité et analyse de vulnérabilités désactivées                           | high / medium | services payants                                                                            |
| Access Analyzer absent dans 15 régions                                                                            | low           | aucune ressource dans ces régions                                                           |
| Gouvernance des charges d'IA (Bedrock, SageMaker) absente : journalisation d'invocation, garde-fous, surveillance | medium / low  | le compte n'en utilise pas ; à traiter avant tout usage                                     |

## 6. Coût

- Aucun service payant n'a été activé : pas de détection de menaces, de conformité, d'analyse de vulnérabilités, d'événements de données CloudTrail ni de ressources de calcul.
- Les ressources créées sont gratuites ou quasi gratuites : première trail d'événements de gestion, analyseur d'accès externe, politique de mots de passe, réglages réseau. Le stockage des logs est limité par l'expiration à 30 jours.
- Le coût réel n'a pas été mesuré sur la facture : à vérifier après un cycle de facturation.

## 7. Recommandations

Les objectifs ci-dessous sont des **propositions** à convenir avec le propriétaire du compte.

| Priorité | Action                                                                                                                             | Objectif proposé                                                  |
| -------- | ---------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| 1        | MFA sur l'utilisateur administrateur et le compte root, remplacement de l'administrateur permanent par un rôle à moindre privilège | 100 % des constats `critical` et `high` d'identité, sous 30 jours |
| 2        | Rotation de la clé d'accès ancienne, suppression des clés inutiles                                                                 | sous 30 jours                                                     |
| 3        | Décider des services payants (détection de menaces, agrégation de conformité) selon le budget et le niveau de risque accepté       | décision écrite, sous 60 jours                                    |
| 4        | Alarmes sur les événements sensibles (usage root, changements de politiques, connexions sans MFA)                                  | après décision sur la journalisation vers CloudWatch              |
| 5        | Chiffrement du bucket de logs par clé KMS et journaux d'accès du bucket                                                            | selon le niveau d'exigence                                        |
| 6        | Avant tout usage de Bedrock ou SageMaker : journalisation, garde-fous, revue des accès                                             | préalable à la mise en service                                    |

Un pourcentage de constats peut masquer un problème grave resté dans le reste : les objectifs portent d'abord sur les sévérités `critical` et `high`, et chaque constat non corrigé est justifié.

## 8. Limites de cet audit

- Prowler vérifie la **configuration** à un instant donné ; il ne remplace ni un test d'intrusion ni une revue de code.
- Le scan est en lecture seule : il ne voit que ce que ses droits permettent.
- Le compte est vide de charges de travail (aucune instance, base de données ni bucket applicatif) : les résultats décrivent un socle de sécurité, pas la protection d'une application.
- Deux contrôles liés à l'accès inutilisé aux services d'IA se sont améliorés sans qu'aucun correctif en soit la cause ; la cause n'a pas été vérifiée.
- L'utilisateur d'audit a une clé temporaire, supprimée en fin de mission. Elle apparaît elle-même comme un constat d'identifiants à longue durée de vie.

## 9. Correctifs après l'audit

**Date :** 2026-11-30 · **Mode :** actions manuelles dans la console AWS, contrôles en lecture seule dans CloudShell.

Les sections précédentes décrivent l'état au 2026-10-19. Aucun nouveau scan Prowler n'a été lancé : les chiffres avant/après restent inchangés et les statuts ci-dessous ne sont pas des résultats Prowler.

| Constat | Action | Vérification | Statut |
| --- | --- | --- | --- |
| MFA absent sur l'utilisateur administrateur | MFA par application d'authentification activé | `list-mfa-devices` : 1 dispositif ; connexion à la console réussie | Fait |
| Clé d'accès de plus de 90 jours (aucune utilisation enregistrée) | clé désactivée, non supprimée | `list-access-keys` : `Inactive` | Fait (désactivation) ; suppression à faire |
| Seconde clé d'accès, relevée ce jour (moins de 90 jours) | clé désactivée, sans remplacement faute de besoin ; non supprimée | `list-access-keys` : `Inactive` | Fait (désactivation) ; suppression à faire |
| Clé d'accès du compte root | aucune action | `get-account-summary` : `AccountAccessKeysPresent` = 0 | Vérifié : absente |
| MFA matériel du compte root absent (critical) | aucune action ; un MFA par application est en place | `get-account-summary` : `AccountMFAEnabled` = 1 ; type lu dans la console | Ouvert |
| Clé temporaire de l'utilisateur d'audit | aucune action ce jour | liste des clés de tous les utilisateurs IAM : aucune clé d'audit restante | Vérifié : aucune clé d'audit |
| Privilèges d'administration permanents (critical) | hors périmètre de cette intervention | non revérifié | Ouvert, risque résiduel |

### Risques résiduels au 2026-11-30

- **Privilèges d'administration permanents :** la compromission d'une session de l'administrateur donne le contrôle du compte. Le MFA réduit la probabilité, pas l'impact. Piste : rôle d'administration assumé à la demande.
- **MFA matériel root :** le MFA par application protège la connexion, mais reste exposé à l'hameçonnage du code. Piste : clé de sécurité physique.
- **Clés désactivées non supprimées :** elles peuvent être réactivées par un principal qui en a le droit. Suppression proposée à partir du 2026-12-07, si aucun usage oublié n'est apparu.
