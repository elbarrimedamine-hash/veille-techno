# TP 4 – Du CSPM au CWPP : protéger un stockage infonuagique

420-E05-UC – Veille technologique en cybersécurité · Évaluation 4  
Nom : Mohammed Amine El Barri  
Groupe de ressources : `rg-cwpp-MA` · Compte de stockage : `cwppma` · Région : Canada Central

---

## Partie A – Mise en place

### Q1 – Paramètres de Defender for Storage

![Defender for Storage activé sur le compte](images/Q1_defender_storage_actif.png)
![Paramètres : analyse des maliciels, limite](images/Q1_parametres_defender_storage.png)

- Protection activée sur le compte de stockage `cwppma` seulement (« Enabled on storage account »), avec « Override subscription-level settings » à Off.
- Analyse des maliciels au chargement : On. Détection de données sensibles : Off.
- Limite mensuelle d’analyse : 10 Go (le portail n’acceptait pas une valeur inférieure à 10 Go).
- Tarification affichée : 10 $/compte de stockage/mois + 0,15 $/Go analysé.
- Obstacle rencontré : la première sauvegarde a échoué pour l’analyse des maliciels (« Microsoft.EventGrid is not registered »). J’ai enregistré le fournisseur de ressources Microsoft.EventGrid dans l’abonnement (gratuit), puis la sauvegarde a réussi.

### Q2 – Pourquoi une seule ressource? Et dans une vraie PME?

J’ai activé Defender for Storage sur le compte `cwppma` seulement, car ce service est payant : 10 $ par compte de stockage par mois, plus 0,15 $ par Go analysé. Au niveau de l’abonnement, tous les comptes de stockage, existants et futurs, auraient été protégés et facturés, y compris ceux qui n’ont rien à voir avec le TP.

Dans une vraie PME, je choisirais plutôt de protéger les comptes qui reçoivent des fichiers de l’extérieur ou qui contiennent des données sensibles, comme le dépôt des fournisseurs. Activer la protection partout devient intéressant quand l’entreprise a plusieurs comptes importants, parce que la protection s’applique automatiquement aux nouveaux comptes et qu’on évite d’en oublier un. Avec un seul technicien, ce choix est aussi plus simple à gérer.

---

## Partie B – Simuler une menace

Fichiers déposés avec Azure Cloud Shell dans le conteneur privé `depot-fournisseurs` :

![Téléversement du fichier EICAR](images/B1_televersement_eicar.png)
![Téléversement du fichier sain](images/B1_televersement_fichier_sain.png)

Heure de téléversement du fichier EICAR : 19 h 46 min 21 s (20 novembre 2026).

### Q3 – Résultat de l’analyse

| Fichier | Balise « Malware Scanning scan result » | Heure d’analyse (UTC) |
|---|---|---|
| `facture-fournisseur.txt` (EICAR) | Malicious | 2026-11-21 00:46:23Z |
| `facture-saine.txt` | No threats found | 2026-11-21 00:47:28Z |

![Balises du fichier EICAR](images/Q3_balises_eicar.png)
![Balises du fichier sain](images/Q3_balises_fichier_sain.png)

Le fichier EICAR a été classé « Malicious » et le fichier sain « No threats found ». Defender a donc distingué correctement le fichier de test du fichier normal, quelques secondes après chaque dépôt.

### Q4 – Tableau de l’alerte

| Élément | Votre réponse |
|---|---|
| Titre de l’alerte | Malicious blob uploaded to storage account |
| Gravité | High (élevée) |
| Ressource touchée | `cwppma` (compte de stockage), Azure subscription 1 |
| Heure de détection | 20 novembre 2026, 19 h 46 (téléversement : 00:46:21Z, analyse : 00:46:23Z) |
| Tactique MITRE ATT&CK indiquée | Lateral Movement (mouvement latéral) |
| Actions recommandées par Defender | Isoler le fichier infecté (le déplacer dans un endroit inaccessible aux autres ou le supprimer) et envisager une réponse automatisée qui supprime les blobs malveillants. Soumettre le fichier à Microsoft pour analyse en cas de faux positif. Consulter les journaux pour savoir qui d’autre a accédé au fichier, retracer l’origine du téléversement, et bloquer ou changer les identifiants si un compte est compromis. |

![Liste des alertes](images/Q4_liste_alerte.png)
![Détails de l’alerte](images/Q4_details_alerte.png)
![Actions recommandées](images/Q4_actions_recommandees.png)

### Q5 – Délai entre le téléversement et l’alerte

Le fichier a été téléversé à 19 h 46 min 21 s et l’analyse a donné le résultat « Malicious » à 19 h 46 min 23 s, soit environ 2 secondes plus tard. L’alerte portait l’heure de 19 h 46 et elle était visible dans le portail à 19 h 52 au plus tard, donc le délai est inférieur à quelques minutes.

Pour une PME, c’est acceptable. Avec des fournisseurs qui déposent des fichiers chaque semaine et un seul technicien, une détection rapide est préférable à une vérification manuelle. Le délai de l’alerte, qui peut atteindre de quelques minutes à une heure, signifie toutefois que quelqu’un pourrait ouvrir le fichier avant. L’idéal serait donc de combiner l’alerte avec une suppression automatique.

### Q6 – Deux autres actions dans une vraie entreprise

Premièrement, je contacterais le fournisseur pour l’informer que son poste est probablement infecté, lui demander de le faire nettoyer et vérifier qu’il n’a pas déposé d’autres fichiers, et je révoquerais temporairement ses accès au dépôt jusqu’à ce que ce soit réglé.

Deuxièmement, j’automatiserais la réponse : activer la suppression automatique des fichiers marqués « Malicious » (par exemple avec une règle déclenchée par l’événement d’analyse) et envoyer une notification par courriel au technicien, pour que les fichiers infectés ne restent pas accessibles aux employés.

### Réaction

- Le fichier EICAR a été supprimé (par erreur, tout le conteneur `depot-fournisseurs` a été supprimé, ce qui a retiré les deux fichiers de test).
- L’alerte a été passée à Resolved :

![Alerte résolue](images/B4_alerte_resolue.png)

---

## Partie C – Veille

### Q7 – Technique MITRE ATT&CK

La technique retenue est **Taint Shared Content (T1080)**. Elle consiste à déposer un contenu malveillant dans un espace de stockage partagé, comme un lecteur réseau ou un dépôt, pour que d’autres personnes l’ouvrent et que le maliciel se propage à leurs systèmes.

Elle correspond au scénario, car un fournisseur dépose un fichier infecté dans le conteneur partagé de la PME, et un employé qui l’ouvrirait pourrait infecter son poste. C’est aussi la tactique « Lateral Movement » indiquée dans l’alerte de Defender.

### Q8 – Menace réelle récente

Opération Dragon Weave est une campagne d’espionnage attribuée avec une confiance modérée à un groupe lié à la Chine, décrite par la société Seqrite dans un rapport de mai 2026. Elle vise des organisations gouvernementales, de recherche et financières en République tchèque et à Taïwan : l’infection commence par un courriel d’hameçonnage avec une pièce jointe ZIP, puis le maliciel échange des données chiffrées avec les attaquants en passant par Azure Blob Storage.

Defender for Storage n’aurait aidé que partiellement : l’analyse au chargement ne protège que les comptes où elle est activée et vérifie les fichiers qu’on y dépose, mais elle ne bloque pas le courriel d’hameçonnage de départ.

Source : Cyware, *Daily Threat Intelligence*, 29 mai 2026 (résumé du rapport de Seqrite).

### Q9 – Limite d’une détection par signature ou réputation

Une détection basée sur la signature ou la réputation ne reconnaît que les maliciels déjà connus. Un nouveau maliciel, un maliciel modifié ou un fichier fabriqué pour une attaque ciblée peut passer sans être détecté, parce qu’il n’a pas encore de signature ni de mauvaise réputation. Mon essai a fonctionné justement parce que le fichier EICAR est connu de tous les antivirus.

---

## Partie D – Comparer et recommander

### Q10 – Tableau comparatif (solution libre choisie : ClamAV)

| Critère | Defender for Storage | ClamAV |
|---|---|---|
| Ce qui est protégé | Le compte de stockage où la protection est activée (fichiers déposés dans ses conteneurs). *Source : mon essai sur `cwppma`.* | Les fichiers que l’on choisit de lui faire analyser, sur le serveur où il est installé. Conçu surtout pour l’analyse des courriels sur des passerelles de messagerie. *Source : docs.clamav.net.* |
| Fonctions de détection | Analyse des maliciels au chargement : le fichier EICAR a reçu la balise « Malicious » 2 secondes après le dépôt, puis une alerte de gravité élevée est apparue. Surveillance de l’activité du compte aussi. *Source : mon essai.* | Moteur antivirus à signatures : analyse à la demande, analyse en continu sous Linux seulement (ClamOnAcc), analyse à l’intérieur des archives et des fichiers compressés. *Source : docs.clamav.net.* |
| Coût (licence et exploitation) | 10 $ par compte de stockage par mois, plus 0,15 $ par Go analysé. *Source : page Plans Defender du portail Azure.* | Licence gratuite (GPLv2). Coût d’exploitation à prévoir : un serveur (3 Gio de RAM minimum recommandés sous Linux) et du temps de technicien. *Source : docs.clamav.net.* |
| Effort d’installation et d’entretien | Faible : activation en quelques clics dans le portail, aucun serveur à gérer. J’ai seulement dû enregistrer le fournisseur Microsoft.EventGrid. *Source : mon essai.* | Plus élevé : installer le logiciel, configurer le démon et mettre à jour les signatures avec FreshClam. *Source : docs.clamav.net.* |
| Intégration avec Azure | Native : alertes dans Defender for Cloud, résultats en balises d’index, journaux et événements Event Grid. *Source : mon essai.* | Aucune intégration Azure n’est indiquée dans la documentation consultée : il faudrait la construire soi-même. *Source : docs.clamav.net.* |
| Compétences requises dans l’équipe | Lire une alerte et gérer un abonnement Azure. *Source : mon essai.* | Administration d’un serveur (probablement Linux), de services et de fichiers de configuration. *Source : docs.clamav.net.* |

### Q11 – Recommandation

Je recommande à la direction d’activer Defender for Storage, avec l’analyse des maliciels au chargement, seulement sur le compte de stockage où les fournisseurs déposent leurs fichiers.

Lors de mon essai, le fichier de test a été marqué « Malicious » deux secondes après son dépôt, et une alerte de gravité élevée est apparue dans le portail, avec des étapes de réponse. Le coût est prévisible : environ 10 $ par mois pour le compte, plus 0,15 $ par Go analysé. Avec des factures déposées chaque semaine, le volume analysé sera très faible. Surtout, la solution ne demande ni serveur ni mise à jour de signatures, ce qui convient à une PME de 25 employés qui n’a qu’un seul technicien.

ClamAV est gratuit, mais il faut installer et entretenir un serveur, planifier les mises à jour de signatures et construire soi-même le lien avec Azure et les alertes. Ce travail coûterait probablement plus cher en temps que l’abonnement. Je le garderais comme solution de secours si le budget devenait un problème.

Limite : Defender ne détecte que les maliciels connus et, dans mon essai, il n’a pas supprimé le fichier tout seul. Il faudrait ajouter une suppression automatique et former le technicien à lire les alertes. La protection ne couvre pas non plus les autres comptes ni les courriels.

---

## Nettoyage

### Q12 – Groupe de ressources supprimé

Le groupe de ressources `rg-cwpp-MA` (compte de stockage `cwppma` et sa rubrique Event Grid système) a été supprimé le 22 novembre 2026. La liste des groupes de ressources ne contient plus que le groupe qui ne fait pas partie de ce TP.

![Liste des groupes de ressources sans rg-cwpp-MA](images/Q12_suppression.png)
![Journal d’activité : Delete Storage Account réussi](images/Q12_journal_activite.png)

Vérification des plans Defender de l’abonnement : seul Foundational CSPM (gratuit) est actif, tous les autres plans sont désactivés.

![Plans Defender de l’abonnement](images/Nettoyage_plans_defender.png)

Remarque : la suppression a eu lieu le 22 novembre, soit deux jours après l’activation de la protection (20 novembre), et non le jour même comme demandé.

---

## Sources (avec date de consultation)

- MITRE ATT&CK, *Taint Shared Content (T1080)* : https://attack.mitre.org/techniques/T1080/ — consulté le 1er décembre 2026
- Cyware, *Daily Threat Intelligence*, 29 mai 2026 (rapport de Seqrite sur l’opération Dragon Weave) : https://www.cyware.com/resources/threat-briefings/daily-threat-briefing/cyware-daily-threat-intelligence-may-29-2026 — consulté le 1er décembre 2026
- ClamAV, documentation officielle : https://docs.clamav.net — consulté le 1er décembre 2026
- Portail Azure, Microsoft Defender for Cloud (plans, tarification, paramètres de Defender for Storage) — observations du 20 au 22 novembre 2026

---

*J’ai utilisé un assistant d’IA pour m’aider à comprendre l’alerte et à rédiger certaines réponses, avec l’autorisation de l’enseignant.*
