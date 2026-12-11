/* pqraka_keygen <out_dir> : writes hn.pk (1184 B, give to UEs) and hn.sk (2400 B, UDM only). */
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include "pqraka.h"

static int put(const char *dir, const char *name, const void *b, size_t n, mode_t mode) {
  char p[512];
  snprintf(p, sizeof(p), "%s/%s", dir, name);
  FILE *f = fopen(p, "wb");
  if (!f || fwrite(b, 1, n, f) != n) {
    perror(p);
    if (f) fclose(f);
    return 1;
  }
  fclose(f);
  chmod(p, mode);
  printf("wrote %s (%zu bytes)\n", p, n);
  return 0;
}

int main(int argc, char **argv) {
  uint8_t pk[PQRAKA_KEM_PK_LEN], sk[PQRAKA_KEM_SK_LEN];
  if (argc != 2) {
    fprintf(stderr, "usage: %s <out_dir>\n", argv[0]);
    return 2;
  }
  if (pqraka_hn_keygen(pk, sk)) return 1;
  int rc = put(argv[1], "hn.pk", pk, sizeof(pk), 0644) | put(argv[1], "hn.sk", sk, sizeof(sk), 0600);
  memset(sk, 0, sizeof(sk));
  return rc;
}
