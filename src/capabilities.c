#include <sys/types.h>
#include <stdio.h>
#include <sys/capability.h>
#include "capabilities.h"

/**
 * Analyse un set de capacités et retourne 1 si des privilèges 
 * sensibles (utilisables pour une escalade) sont détectés.
 */
int is_capability_dangerous(cap_t caps) {
    // Liste des capacités critiques à surveiller
    int dangerous_caps[] = {
        CAP_SYS_ADMIN,   // Presque root
        CAP_SYS_PTRACE,  // Injection/Espionnage de processus
        CAP_NET_RAW,     // Sniffing réseau
        CAP_CHOWN,       // Changement de proprio
        CAP_DAC_OVERRIDE // Outrepasser les permissions de fichiers
    };

    int num_caps = sizeof(dangerous_caps) / sizeof(dangerous_caps[0]);

    for (int i = 0; i < num_caps; i++) {
        cap_flag_value_t value;
        // On vérifie si la capacité est active dans le set EFFECTIVE
        if (cap_get_flag(caps, dangerous_caps[i], CAP_EFFECTIVE, &value) == 0) {
            if (value == CAP_SET) return 1; // Flag de danger !
        }
    }
    return 0;
}

/**
 * Affiche les capacités sous forme de texte pour un PID donné
 */
void print_process_capabilities(pid_t pid) {
    cap_t caps = cap_get_pid(pid);
    if (caps == NULL) {
        return;
    }

    char *cap_text = cap_to_text(caps, NULL);
    if (cap_text) {
        printf("%s", cap_text);
        cap_free(cap_text);
    }

    cap_free(caps);
}