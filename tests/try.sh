cat > /tmp/p.c <<'E'
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <libproc.h>
#include <sys/sysctl.h>
int sandbox_init(const char*,uint64_t,char**);
int main(int n,char**w){ char*e=0; int other=atoi(w[2]);
 pid_t child=fork(); if(!child){sleep(5);_exit(0);} // same group
 setpgid(0,0); pid_t near=fork(); if(!near){sleep(5);_exit(0);}
 if(sandbox_init(w[1],0,&e)){printf("  bad: %s\n",e);return 1;}
 int who[]={getpid(),near,child,other}; const char*names[]={"self","group","child-out","other"};
 for(int i=0;i<4;i++){ struct proc_bsdshortinfo s; struct proc_bsdinfo b; static char big[65536]; size_t z=sizeof big; int m[]={CTL_KERN,KERN_PROCARGS2,who[i]};
  int r1=proc_pidinfo(who[i],PROC_PIDT_SHORTBSDINFO,0,&s,sizeof s),e1=errno; int r2=proc_pidinfo(who[i],PROC_PIDTBSDINFO,0,&b,sizeof b); 
  struct rusage_info_v4 ri; int r3=proc_pid_rusage(who[i],4,(rusage_info_t*)&ri);
  int r=sysctl(m,3,big,&z,0,0); printf("  %-10s short %d(%d) bsd %d usage %d args %d %zu\n",names[i],r1,e1,r2,r3,r,z);}
 int m[]={CTL_KERN,KERN_PROC,KERN_PROC_ALL}; size_t z=0; printf("  all %d %zu", sysctl(m,3,0,&z,0,0),z); int pids[999]; printf(" list %d\n",proc_listpids(1,0,pids,sizeof pids)); kill(near,9); }
E
cc -w -o /tmp/p /tmp/p.c
perl -e 'setpgrp; exec "sleep","1000"' & o=$!; sleep 1
c='(version 1)(deny default)(allow file-write-data (literal "/dev/fd/1"))(allow process-fork)(allow signal (target pgrp))'
for r in '(allow process-info*)(allow sysctl-read)' '(allow sysctl-read)' '(allow process-info* (target self))(allow sysctl-read)(deny sysctl-read (sysctl-name-prefix "kern.proc"))' '(allow process-info* (target pgrp))' \
 '(deny process-info*)' '(deny process-info-pidinfo)' '(allow process-info* (target same-sandbox))' '(allow process-info-pidinfo (target pgrp))' '(deny process-info* (target others))' '(allow process-info*)(deny process-info* (target others))(deny sysctl-read (sysctl-name "kern.procargs2"))' \
 '(allow sysctl-read)(deny sysctl-read (sysctl-name-regex #"^kern.proc"))' '(allow sysctl-read (sysctl-name-prefix "hw."))'; do
echo "$r"; /tmp/p "$c$r" $o; done
kill $o
# 1798326865
# 1798327077
