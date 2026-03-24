#include <sys/types.h>  // DOIT ÊTRE EN PREMIER
#include <stdio.h>
#include <stdlib.h>
#include <dirent.h>
#include <ctype.h>
#include <sys/stat.h>
#include <sys/capability.h>
#include <unistd.h>
#include <time.h>
#include <signal.h>
#include "scanner.h"
#include "capabilities.h"

// Chemin absolu vers le fichier de log système
#define LOG_PATH "/var/log/shadow-watcher.log"

// Gestion de la déduplication (Mémoire des alertes)
#define MAX_TRACKED 1000
static pid_t tracked_pids[MAX_TRACKED];
static int tracked_count = 0;

// Vérifie si un PID est déjà dans notre liste de surveillance
int is_already_tracked(pid_t pid) {
    for (int i = 0; i < tracked_count; i++) {
        if (tracked_pids[i] == pid) return 1;
    }
    return 0;
}

// Ajoute un PID à la liste pour éviter les doublons dans les logs
void add_to_tracked(pid_t pid) {
    if (tracked_count < MAX_TRACKED) {
        tracked_pids[tracked_count++] = pid;
    }
}

// Nettoie la liste : si un processus n'existe plus, on l'enlève de la mémoire
void cleanup_tracked_pids() {
    for (int i = 0; i < tracked_count; i++) {
        if (kill(tracked_pids[i], 0) == -1) {
            tracked_pids[i] = tracked_pids[tracked_count - 1];
            tracked_count--;
            i--; 
        }
    }
}

// Enregistre l'alerte dans le répertoire système /var/log/
void log_alert(pid_t pid, const char *name, uid_t uid, const char *caps) {
    FILE *log_file = fopen(LOG_PATH, "a");
    if (log_file == NULL) {
        // Alerte si l'utilisateur n'a pas les droits d'écriture dans /var/log
        fprintf(stderr, "\033[1;33m[!] Erreur log : Impossible d'écrire dans %s. Lancez avec sudo.\033[0m\n", LOG_PATH);
        return;
    }

    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    char timestamp[64];
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", t);

    fprintf(log_file, "[%s] ALERT: PID=%d | NAME=%s | UID=%u | CAPS=%s\n", 
            timestamp, pid, name, uid, caps);
    fclose(log_file);
}

// Récupère l'UID du propriétaire du processus
uid_t get_process_uid(pid_t pid) {
    char path[256];
    struct stat st;
    snprintf(path, sizeof(path), "/proc/%d", pid);
    return (stat(path, &st) == 0) ? st.st_uid : (uid_t)-1;
}

// Vérifie si le nom du dossier est un PID (chiffres uniquement)
int is_pid_dir(const char *name) {
    for (int i = 0; name[i] != '\0'; i++) {
        if (!isdigit(name[i])) return 0;
    }
    return 1;
}

// Récupère le nom du binaire (comm)
void get_process_name(pid_t pid, char *name, size_t len) {
    char path[256];
    snprintf(path, sizeof(path), "/proc/%d/comm", pid);
    FILE *f = fopen(path, "r");
    if (f) {
        if (fgets(name, len, f)) {
            for (int i = 0; name[i] != '\0'; i++) {
                if (name[i] == '\n') name[i] = '\0';
            }
        }
        fclose(f);
    } else {
        snprintf(name, len, "unknown");
    }
}

// Fonction principale de scan avec statistiques et horodatage
void scan_all_processes() {
    DIR *dir;
    struct dirent *entry;
    int proc_scanned = 0;
    int alerts_found = 0;

    // Récupération de l'heure actuelle pour l'affichage console
    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    char time_str[10];
    strftime(time_str, sizeof(time_str), "%H:%M:%S", t);

    cleanup_tracked_pids();

    dir = opendir("/proc");
    if (dir == NULL) {
        perror("[!] Erreur ouverture /proc");
        return;
    }

    printf("\n\033[1;34m[*] [%s] Analyse Shadow-Watcher en cours...\033[0m\n", time_str);
    printf("%-8s %-15s %-8s %s\n", "PID", "NOM", "UID", "CAPABILITIES");
    printf("----------------------------------------------------------------------\n");

    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_type == DT_DIR && is_pid_dir(entry->d_name)) {
            proc_scanned++;
            pid_t pid = (pid_t)atoi(entry->d_name);
            
            if (is_already_tracked(pid)) continue;

            uid_t uid = get_process_uid(pid);
            cap_t caps = cap_get_pid(pid);
            if (caps == NULL) continue;

            if (uid != 0 && is_capability_dangerous(caps)) {
                alerts_found++;
                char proc_name[256];
                get_process_name(pid, proc_name, sizeof(proc_name));
                
                char *cap_text = cap_to_text(caps, NULL);
                if (cap_text) {
                    printf("\033[1;31m%-8d %-15s %-8d %s [NOUVEAU]\033[0m\n", 
                           pid, proc_name, uid, cap_text);
                    
                    log_alert(pid, proc_name, uid, cap_text);
                    add_to_tracked(pid);
                    
                    cap_free(cap_text);
                }
            }
            cap_free(caps);
        }
    }
    closedir(dir);
    printf("----------------------------------------------------------------------\n");
    printf("[+] Scan terminé : %d processus analysés | %d nouvelle(s) alerte(s).\n", 
           proc_scanned, alerts_found);
}