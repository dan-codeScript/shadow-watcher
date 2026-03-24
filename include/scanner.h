#ifndef SCANNER_H
#define SCANNER_H

#include <sys/types.h>
#include <stdio.h>   // Nécessaire pour size_t
#include <unistd.h>  // Standard pour les types système sous Linux

/**
 * Enregistre une alerte dans le fichier shadow_watcher.log avec un timestamp.
 */
void log_alert(pid_t pid, const char *name, uid_t uid, const char *caps);

/**
 * Parcourt /proc pour lister et analyser tous les processus actifs.
 * Identifie ceux possédant des privilèges suspects.
 */
void scan_all_processes();

/**
 * Vérifie si un nom de dossier est un PID valide (uniquement des chiffres).
 */
int is_pid_dir(const char *name);

/**
 * Récupère l'UID (propriétaire) d'un processus via son PID.
 */
uid_t get_process_uid(pid_t pid);

/**
 * Récupère le nom du binaire associé à un PID (lit /proc/[PID]/comm).
 */
void get_process_name(pid_t pid, char *name, size_t len);

#endif