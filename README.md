# Shadow-Watcher (v1.0)
**Lightweight EDR for Linux Capabilities Monitoring**

[![Linux](https://img.shields.io/badge/OS-Linux-orange.svg)](https://www.linux.org/)
[![Language](https://img.shields.io/badge/Language-C-blue.svg)](https://en.wikipedia.org/C_(programming_language))
[![Security](https://img.shields.io/badge/Focus-Cybersecurity-red.svg)](#)

**Shadow-Watcher** est une solution de surveillance de sécurité (EDR léger) conçue pour détecter les processus suspects exploitant les **Linux Capabilities**. 

Il identifie en temps réel les processus exécutés par des utilisateurs non-privilégiés (UID != 0) possédant des privilèges système critiques (ex: `CAP_SYS_ADMIN`, `CAP_NET_RAW`), souvent vecteurs d'escalade de privilèges (LPE) ou d'exfiltration.

---

## Points Forts
-  **Kernel-Native** : Analyse directe du répertoire `/proc` pour une exploration sans dépendances lourdes.
-  **Moteur de Détection** : Cible spécifiquement les capacités "dangereuses" pouvant mener à une compromission totale.
-  **Monitoring Temps Réel** : Système de scan cyclique avec affichage de l'heure et statistiques.
-  **Logging Professionnel** : Journalisation persistante dans `/var/log/shadow-watcher.log` (requiert privilèges root).
-  **Smart Deduplication** : Mémoire interne des alertes pour éviter la pollution des logs et du CPU.

## Installation

### Prérequis
Système Linux (Testé sur **Kali Linux**, Ubuntu, Debian) avec `libcap-dev` :
```bash
sudo apt update && sudo apt install libcap-dev make gcc -y

Compilation
```bash
- git clone [https://github.com/votre-user/shadow-watcher.git](https://github.com/votre-user/shadow-watcher.git)
- cd shadow-watcher
- make

Utilisation
```bash
- sudo ./bin/shadow-watcher

Les alertes sont consultables en temps réel via :
- tail -f /var/log/shadow-watcher.log# shadow-watcher
