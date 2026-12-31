#ifndef NOMAD_UTILS_H
#define NOMAD_UTILS_H

struct pad;

int ld(struct pad *out, int argc, char **argv);
int catf(struct pad *out, int argc, char **argv);
int cpf(struct pad *out, int argc, char **argv);
int cpt(struct pad *out, int argc, char **argv);
int crd(struct pad *out, int argc, char **argv);
int dlf(struct pad *out, int argc, char **argv);
int dlt(struct pad *out, int argc, char **argv);
int vers(struct pad *out, int argc, char **argv);
int keepv(struct pad *out, int argc, char **argv);
int trash(struct pad *out, int argc, char **argv);
int undel(struct pad *out, int argc, char **argv);
int purge(struct pad *out, int argc, char **argv);
int hist(struct pad *out, int argc, char **argv);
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

int sysinst(struct pad *out, int argc, char **argv);
int part(struct pad *out, int argc, char **argv);
int df(struct pad *out, int argc, char **argv);
int uptime(struct pad *out, int argc, char **argv);
int nomad_free(struct pad *out, int argc, char **argv);
int logread(struct pad *out, int argc, char **argv);
int nomad_stat(struct pad *out, int argc, char **argv);
int head(struct pad *out, int argc, char **argv);
int tail(struct pad *out, int argc, char **argv);
int grep(struct pad *out, int argc, char **argv);
int wc(struct pad *out, int argc, char **argv);
int hexdump(struct pad *out, int argc, char **argv);
int netstat(struct pad *out, int argc, char **argv);
int netset(struct pad *out, int argc, char **argv);
int netcfg(struct pad *out, int argc, char **argv);
int resolve(struct pad *out, int argc, char **argv);
int tcpcheck(struct pad *out, int argc, char **argv);
int find(struct pad *out, int argc, char **argv);
int du(struct pad *out, int argc, char **argv);
int sha256sum(struct pad *out, int argc, char **argv);
int play(struct pad *out, int argc, char **argv);

#endif
