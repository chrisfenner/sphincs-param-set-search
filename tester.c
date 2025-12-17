/*
 * This program will run security-strength tests against a proposed SLH-DSA
 * parameter set.
 */

#include "gamma.h"
#include "search.h"
#include <ctype.h>
#include <stdio.h>

/* Copied from main.c to minimize the diff.

/*
 * Routine used to parse parameters in the form XXX=<number>
 * It returns either 0 (parameter wasn't of that form) or the value of <number>
 */
static unsigned long get_int_param(const char *arg, const char *param_name) {
  /*
   * Check if we have the expected prefix
   */
  while (*param_name) {
    if (*arg++ != *param_name++) {
      return 0; /* Nope; not a match */
    }
  }
  if (!isdigit(*arg))
    return 0; /* Not followed by a number */

  /* We do; convert the number, and return it */
  unsigned long val = 0;
  do {
    val = 10 * val + *arg++ - '0';
  } while (isdigit(*arg));
  if (*arg != '\0')
    return 0; /* Oops; not expecting anything after */
              /* the last digit */
  return val;
}

static void usage(const char *program) {
  fprintf(stderr, "Usage: %s params\n", program);
  fprintf(stderr,
          "Supported parameters:\n"
          "    s=#    Security level; must be specified\n"
          "           128 = NIST level 1, 192 = level 3, 256 = level 5\n"
          "    h=#    Total hypertree height (also known as h')\n"
          "    d=#    Hypertree dimension (divides h)\n"
          "    a=#    FORS tree height\n"
          "    k=#    FORS tree count\n"
          "    w=#    Winternitz parameter\n");
}

/*
 * The main routine: parse the arguments, and pass them to the routines that
 * will do the real work
 */
int main(int argc, char **argv) {
  /*
   * Input values
   */

  /* Target security level */
  int sec_level = 0;
  /* log_2 of the number of signatures at target security level */
  int num_sig = 0;
  /* Hypertree height */
  unsigned char h;
  /* Number of Merkle trees */
  unsigned char d;
  /* Height of each FORS tree */
  unsigned char a;
  /* Number of FORS trees */
  unsigned char k;
  /* Winternitz parameter used */
  unsigned short w;
  /* Size of the signature */

  /*
   * Computed values
   */

  /* Size in bytes of the signature */
  unsigned sig_size;
  /* Number of hashes computed during signing */
  unsigned sig_time;
  /* Number of hashes computed during verification */
  unsigned ver_time;

  /* Parse the parameters */
  for (int i = 1; i < argc; i++) {
    unsigned long t;
    /* Check for security level */
    if ((t = get_int_param(argv[i], "s=")) != 0) {
      sec_level = t;
    }
    /* Check for h */
    else if ((t = get_int_param(argv[i], "h=")) != 0) {
      h = t;
    }
    /* Check for the d */
    else if ((t = get_int_param(argv[i], "d=")) != 0) {
      d = t;
    }
    /* Check for the a */
    else if ((t = get_int_param(argv[i], "a=")) != 0) {
      a = t;
    }
    /* Check for the k */
    else if ((t = get_int_param(argv[i], "k=")) != 0) {
      k = t;
    } /* Check for the w */
    else if ((t = get_int_param(argv[i], "w=")) != 0) {
      w = t;
    } else {
      fprintf(stderr, "unrecognized parameter '%s'\n", argv[i]);
      usage(argv[0]);
      return 0;
    }
  }

  /* Check if all the mandatory parameters were provided */
  if (sec_level == 0) {
    fprintf(stderr, "s not specified\n");
    usage(argv[0]);
    return 0;
  }
  if (h == 0) {
    fprintf(stderr, "h not specified\n");
    usage(argv[0]);
    return 0;
  }
  if (d == 0) {
    fprintf(stderr, "d not specified\n");
    usage(argv[0]);
    return 0;
  }
  if (a == 0) {
    fprintf(stderr, "a not specified\n");
    usage(argv[0]);
    return 0;
  }
  if (k == 0) {
    fprintf(stderr, "k not specified\n");
    usage(argv[0]);
    return 0;
  }
  if (w == 0) {
    fprintf(stderr, "w not specified\n");
    usage(argv[0]);
    return 0;
  }

  /* Check security level */
  int sigs = compute_sigs_at_sec_level(sec_level, h, a, k);

  printf("Signatures at target security level (%d): 2^%d.%d\n", sec_level,
         sigs / 100, sigs % 100);

  return 0;
}
