#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include "scanner.h"

// Fonction pour afficher la bannière ASCII avec ta signature
void print_banner() {
    printf("\033[1;36m"); // Bleu Cyan gras
    printf("  ██████  ██   ██  █████  ██████   ██████  ██     ██ \n");
    printf(" ██       ██   ██ ██   ██ ██   ██ ██    ██ ██     ██ \n");
    printf("  █████   ███████ ███████ ██   ██ ██    ██ ██  █  ██ \n");
    printf("      ██  ██   ██ ██   ██ ██   ██ ██    ██ ██ ███ ██ \n");
    printf("  ██████  ██   ██ ██   ██ ██████   ██████   ███ ███  \n");
    printf("                                                     \n");
    printf("  ██     ██  █████  ████████  ██████ ██   ██ ███████ ██████  \n");
    printf("  ██     ██ ██   ██    ██    ██      ██   ██ ██      ██   ██ \n");
    printf("  ██  █  ██ ███████    ██    ██      ███████ █████   ██████  \n");
    printf("  ██ ███ ██ ██   ██    ██    ██      ██   ██ ██      ██   ██ \n");
    printf("   ███ ███  ██   ██    ██     ██████ ██   ██ ███████ ██   ██ \n");
    printf("\n");
    printf("  \033[1;37m> Version 1.0 | Mode: Real-time EDR Monitoring\033[0m\n");
    printf("  \033[1;32m> Created by DAN MALUMA\033[0m\n");
    printf("  \033[0;90m----------------------------------------------------------\033[0m\n\n");
}

// Gestionnaire de signal pour un arrêt propre
void handle_sigint(int sig) {
    (void)sig;
    printf("\n\n\033[1;33m[!] Signal d'arrêt reçu. Fermeture sécurisée...\033[0m\n");
    printf("\033[0;90m[#] Logs sauvegardés dans /var/log/shadow-watcher.log\033[0m\n");
    exit(0);
}

int main() {
    // Intercepter Ctrl+C (SIGINT)
    signal(SIGINT, handle_sigint);

    // Nettoyage de l'écran avant le démarrage
    printf("\e[1;1H\e[2J"); 

    print_banner();

    printf("\033[1;32m[+] Surveillance système lancée avec succès.\033[0m\n");
    printf("[*] Analyse des Linux Capabilities en cours...\n");
    printf("[*] Appuyez sur \033[1;31mCtrl+C\033[0m pour arrêter le processus.\n\n");

    while (1) {
        // Lancer le scan (qui contient maintenant l'heure et les stats)
        scan_all_processes();

        // Indicateur visuel d'attente
        printf("\n\033[0;90m[#] Prochain scan automatique dans 10 secondes...\033[0m\n");
        sleep(10);
    }

    return 0;
}