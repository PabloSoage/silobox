// several kinds of work, each one timed
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec*1e-9;}
#define N __attribute__((noinline))
N unsigned ints(int n){unsigned a=1,b=2;for(int i=0;i<n;i++){a=a*1103515245+12345;b^=a>>7;if(b&1)b+=a;else b-=3;}return a^b;}
N int fib(int n){return n<2?n:fib(n-1)+fib(n-2);}
static int cmp(const void*a,const void*b){int x=*(int*)a,y=*(int*)b;return x<y?-1:x>y;}
N double mat(int n){static double a[120][120],b[120][120],c[120][120];for(int i=0;i<120;i++)for(int j=0;j<120;j++)a[i][j]=i+j,b[i][j]=i-j;double s=0;while(n--){for(int i=0;i<120;i++)for(int j=0;j<120;j++){double t=0;for(int k=0;k<120;k++)t+=a[i][k]*b[k][j];c[i][j]=t;}s+=c[n%120][3];}return s;}
N unsigned crc(const uint8_t*p,int n){static uint32_t t[256];if(!t[1])for(int i=0;i<256;i++){uint32_t c=i;for(int k=0;k<8;k++)c=c&1?0xedb88320^c>>1:c>>1;t[i]=c;}uint32_t c=~0;while(n--)c=t[(c^*p++)&255]^c>>8;return ~c;}
typedef int (*op)(int);
N int o0(int x){return x+1;} N int o1(int x){return x*3;} N int o2(int x){return x^5;} N int o3(int x){return x-7;}
N int vm(int n){op t[]={o0,o1,o2,o3};int x=1;for(int i=0;i<n;i++)x=t[(x>>2)&3](x);return x;}
N int sw(int n){int x=1;for(int i=0;i<n;i++)switch((x>>3)&7){case 0:x+=3;break;case 1:x*=5;break;case 2:x^=9;break;case 3:x-=i;break;case 4:x+=i*2;break;case 5:x=~x;break;case 6:x=x<<1|1;break;default:x>>=1;}return x;}
N float vec(int n){static float a[4096],b[4096];for(int i=0;i<4096;i++)a[i]=i,b[i]=1;while(n--)for(int i=0;i<4096;i++)b[i]=a[i]*0.5f+b[i]*0.25f;return b[77];}
int main(){double t;
#define T(name,e) t=now();{volatile typeof(e) r=e;(void)r;}printf("%-8s %7.1f\n",name,(now()-t)*1000)
T("ints",ints(60000000));T("fib",fib(33));
int*v=malloc(4000000);for(int i=0;i<1000000;i++)v[i]=(i*7919u)%1000003;t=now();qsort(v,1000000,4,cmp);printf("%-8s %7.1f\n","qsort",(now()-t)*1000);
T("matrix",mat(20));uint8_t*p=malloc(1<<24);for(int i=0;i<1<<24;i++)p[i]=i*7;T("crc",crc(p,1<<24));
T("calls",vm(20000000));T("switch",sw(30000000));T("vectors",vec(10000));
t=now();for(int i=0;i<40;i++){memcpy(p+(1<<23),p,1<<23);__asm__ volatile("":::"memory");}printf("%-8s %7.1f\n","memcpy",(now()-t)*1000);
t=now();char b[64];int s=0;for(int i=0;i<300000;i++)s+=snprintf(b,64,"%d %s %x %.3f",i,"abc",i*3,i*.5);printf("%-8s %7.1f\n","printf",(now()-t)*1000);
struct timespec q;t=now();for(int i=0;i<1000000;i++)clock_gettime(CLOCK_MONOTONIC,&q);printf("%-8s %7.1f ns\n","clock",(now()-t)*1000);
extern int getppid(void);t=now();for(int i=0;i<1000000;i++)getppid();printf("%-8s %7.1f ns\n","getppid",(now()-t)*1000);}
