#ifndef NOMAD_UTILS_H
#define NOMAD_UTILS_H

struct pad;

int ld(struct pad *out, int argc, char **argv);
int catf(struct pad *out, int argc, char **argv);
int cpf(struct pad *out, int argc, char **argv);
int crd(struct pad *out, int argc, char **argv);
int dlf(struct pad *out, int argc, char **argv);
int mvf(struct pad *out, int argc, char **argv);
int chn(struct pad *out, int argc, char **argv);
int lvolfs(struct pad *out, int argc, char **argv);
int nomad_date(struct pad *out, int argc, char **argv);
int shut(struct pad *out, int argc, char **argv);
int load(struct pad *out, int argc, char **argv);
int tasks(struct pad *out, int argc, char **argv);
int usr(struct pad *out, int argc, char **argv);
int chpass(struct pad *out, int argc, char **argv);
int salvol(struct pad *out, int argc, char **argv);
int invol(struct pad *out, int argc, char **argv);
int pst(struct pad *out, int argc, char **argv);
int devtree(struct pad *out, int argc, char **argv);

#endif
