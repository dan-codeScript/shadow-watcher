#ifndef CAPABILITIES_H
#define CAPABILITIES_H

#include <sys/capability.h>
#include <sys/types.h>

// Affiche les capacités d'un processus spécifique sur la console
void print_process_capabilities(pid_t pid);

// Analyse un set de capacités et retourne 1 si des privilèges sensibles sont détectés
int is_capability_dangerous(cap_t caps);

#endif