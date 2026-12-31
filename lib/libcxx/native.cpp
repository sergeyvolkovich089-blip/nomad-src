// Native libc++ platform glue. Kernel capabilities and the shared nomad-rt
// thread/futex implementation, without libposix or POSIX process state.
#include <__thread/support.h>
#include <nomad.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <ctime>

extern "C" {
uintptr_t __nomad_c_thread_spawn_sized(void (*)(uintptr_t), uintptr_t, size_t);
uintptr_t __nomad_c_thread_id(uintptr_t);
int __nomad_c_thread_join(uintptr_t);
void __nomad_c_thread_detach(uintptr_t);
void __nomad_c_sleep_ns(uint64_t);
bool __nomad_c_futex_wait(const uint32_t*, uint32_t, uint64_t);
void __nomad_c_futex_wake(const uint32_t*, bool);
}

namespace {
constexpr uint64_t forever = UINT64_MAX;
uintptr_t current() { uintptr_t tp; asm("mov %%fs:0,%0" : "=r"(tp)); return tp; }
bool try_lock(uint32_t* p) {
  uint32_t old=0; return __atomic_compare_exchange_n(p,&old,1,false,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED);
}
void lock(uint32_t* p) { while (!try_lock(p)) __nomad_c_futex_wait(p,1,forever); }
void unlock(uint32_t* p) { __atomic_store_n(p,0,__ATOMIC_RELEASE); __nomad_c_futex_wake(p,false); }

struct Destructor { void (*fn)(void*); void* value; Destructor* next; };
thread_local Destructor* dtors;
thread_local bool worker;
thread_local bool main_registered;
constexpr unsigned max_keys=64;
using Dtor = void (*)(void*);
Dtor keys[max_keys];
uint32_t key_lock, key_count;
thread_local void* values[max_keys];

void run_dtors() {
  while (dtors) { Destructor* d=dtors; dtors=d->next; auto fn=d->fn; auto v=d->value; free(d); fn(v); }
  for (int pass=0;pass<4;++pass) {
    bool again=false;
    unsigned n=__atomic_load_n(&key_count,__ATOMIC_ACQUIRE);
    for (unsigned i=0;i<n;++i) if (values[i] && keys[i]) {
      void* v=values[i]; values[i]=nullptr; keys[i](v); again=true;
    }
    if (!again) break;
  }
}
void register_main() { if (!worker && !main_registered) { main_registered=true; atexit(run_dtors); } }
struct Start { void* (*fn)(void*); void* arg; };
void launch(uintptr_t arg) {
  worker=true;
  auto* p=reinterpret_cast<Start*>(arg); Start s=*p; free(p);
  s.fn(s.arg); run_dtors();
}
}

extern "C" int __cxa_thread_atexit(void (*fn)(void*), void* value, void*) noexcept {
  auto* d=static_cast<Destructor*>(malloc(sizeof(Destructor)));
  if (!d) return -1;
  register_main(); *d={fn,value,dtors}; dtors=d; return 0;
}
// A thread that ends as one of std::thread's does: its thread_local objects
// are destroyed. 0: no memory or no place for it.
extern "C" uintptr_t __nomad_cxx_thread_spawn(void* (*fn)(void*), void* arg, size_t stack) {
  auto* s=static_cast<Start*>(malloc(sizeof(Start))); if (!s) return 0;
  *s={fn,arg};
  auto t=__nomad_c_thread_spawn_sized(launch,reinterpret_cast<uintptr_t>(s),stack);
  if (!t) free(s);
  return t;
}
extern "C" int __nomad_cxx_unwind_lock(uint32_t* p) { lock(p); return 0; }
extern "C" int __nomad_cxx_unwind_unlock(uint32_t* p) { unlock(p); return 0; }
extern "C" long __nomad_cxx_sysconf(int) {
  uint64_t unused; auto n=nomad_cpu_stats(UINT64_MAX,&unused); return n>0 ? n : 1;
}
extern "C" int __nomad_cxx_getentropy(void* dst, size_t n) {
  if (n>256 || nomad_random(dst,n)<0) { errno=EIO; return -1; } return 0;
}
extern "C" int __nomad_cxx_strerror_r(int error, char* buf, size_t len) {
  const char *s=strerror(error); size_t n=strlen(s);
  if (!len) return ERANGE;
  size_t k=n<len ? n : len-1; memcpy(buf,s,k); buf[k]=0;
  return n<len ? 0 : ERANGE;
}
extern "C" int __nomad_cxx_clock_gettime(int clock, struct timespec* ts) {
  uint64_t ns;
  if (clock==0) {
    auto now=nomad_time_realtime(); if (now<0) { errno=EIO; return -1; } ns=now;
  } else if (clock==1) {
    auto now=nomad_time_now(), freq=nomad_time_freq();
    if (now<0 || freq<=0) { errno=EIO; return -1; }
    ns=static_cast<uint64_t>(static_cast<__uint128_t>(now)*1000000000/freq);
  } else { errno=EINVAL; return -1; }
  ts->tv_sec=ns/1000000000; ts->tv_nsec=ns%1000000000; return 0;
}

_LIBCPP_BEGIN_NAMESPACE_STD
int __libcpp_mutex_lock(__libcpp_mutex_t* p) { lock(p); return 0; }
bool __libcpp_mutex_trylock(__libcpp_mutex_t* p) { return try_lock(p); }
int __libcpp_mutex_unlock(__libcpp_mutex_t* p) { unlock(p); return 0; }
int __libcpp_mutex_destroy(__libcpp_mutex_t*) { return 0; }
int __libcpp_recursive_mutex_init(__libcpp_recursive_mutex_t* p) { *p={}; return 0; }
bool __libcpp_recursive_mutex_trylock(__libcpp_recursive_mutex_t* p) {
  auto id=current();
  if (__atomic_load_n(&p->owner,__ATOMIC_RELAXED)==id) { ++p->depth; return true; }
  if (!try_lock(&p->lock)) return false;
  __atomic_store_n(&p->owner,id,__ATOMIC_RELAXED); p->depth=1; return true;
}
int __libcpp_recursive_mutex_lock(__libcpp_recursive_mutex_t* p) {
  if (__libcpp_recursive_mutex_trylock(p)) return 0;
  lock(&p->lock); __atomic_store_n(&p->owner,current(),__ATOMIC_RELAXED); p->depth=1; return 0;
}
int __libcpp_recursive_mutex_unlock(__libcpp_recursive_mutex_t* p) {
  if (__atomic_load_n(&p->owner,__ATOMIC_RELAXED)!=current()) return EPERM;
  if (--p->depth==0) { __atomic_store_n(&p->owner,0,__ATOMIC_RELAXED); unlock(&p->lock); } return 0;
}
int __libcpp_recursive_mutex_destroy(__libcpp_recursive_mutex_t*) { return 0; }
int __libcpp_condvar_signal(__libcpp_condvar_t* p) { __atomic_add_fetch(p,1,__ATOMIC_RELEASE); __nomad_c_futex_wake(p,false); return 0; }
int __libcpp_condvar_broadcast(__libcpp_condvar_t* p) { __atomic_add_fetch(p,1,__ATOMIC_RELEASE); __nomad_c_futex_wake(p,true); return 0; }
int __libcpp_condvar_wait(__libcpp_condvar_t* p,__libcpp_mutex_t* m) {
  auto seq=__atomic_load_n(p,__ATOMIC_ACQUIRE); unlock(m); __nomad_c_futex_wait(p,seq,forever); lock(m); return 0;
}
int __libcpp_condvar_timedwait(__libcpp_condvar_t* p,__libcpp_mutex_t* m,__libcpp_timespec_t* ts) {
  timespec now{}; if (__nomad_cxx_clock_gettime(0,&now)) return EINVAL;
  __int128 diff=(static_cast<__int128>(ts->tv_sec)-now.tv_sec)*1000000000+ts->tv_nsec-now.tv_nsec;
  if (diff<=0) return ETIMEDOUT;
  auto seq=__atomic_load_n(p,__ATOMIC_ACQUIRE); unlock(m);
  bool woke=__nomad_c_futex_wait(p,seq,diff>=forever ? forever-1 : static_cast<uint64_t>(diff));
  lock(m); return woke ? 0 : ETIMEDOUT;
}
int __libcpp_condvar_destroy(__libcpp_condvar_t*) { return 0; }
int __libcpp_execute_once(__libcpp_exec_once_flag* p, void (*fn)()) {
  for (;;) { auto v=__atomic_load_n(p,__ATOMIC_ACQUIRE); if(v==2) return 0;
    if(v==0 && try_lock(p)) { try { fn(); } catch(...) { unlock(p); throw; } __atomic_store_n(p,2,__ATOMIC_RELEASE); __nomad_c_futex_wake(p,true); return 0; }
    __nomad_c_futex_wait(p,1,forever);
  }
}
int __libcpp_thread_create(__libcpp_thread_t* t, void* (*fn)(void*), void* arg) {
  *t=__nomad_cxx_thread_spawn(fn,arg,2<<20); return *t ? 0 : EAGAIN;
}
__libcpp_thread_id __libcpp_thread_get_current_id() { return current(); }
__libcpp_thread_id __libcpp_thread_get_id(const __libcpp_thread_t* t) { return *t ? __nomad_c_thread_id(*t) : 0; }
int __libcpp_thread_join(__libcpp_thread_t* t) { return __nomad_c_thread_join(*t); }
int __libcpp_thread_detach(__libcpp_thread_t* t) { __nomad_c_thread_detach(*t); return 0; }
void __libcpp_thread_yield() { nomad_task_yield(); }
void __libcpp_thread_sleep_for(const chrono::nanoseconds& d) { if (d.count()>0) __nomad_c_sleep_ns(d.count()); }
int __libcpp_tls_create(__libcpp_tls_key* key, Dtor dtor) {
  lock(&key_lock); auto n=key_count;
  if (n==max_keys) { unlock(&key_lock); return EAGAIN; }
  keys[n]=dtor; *key=n; __atomic_store_n(&key_count,n+1,__ATOMIC_RELEASE); unlock(&key_lock); return 0;
}
void* __libcpp_tls_get(__libcpp_tls_key k) { return k<max_keys ? values[k] : nullptr; }
int __libcpp_tls_set(__libcpp_tls_key k,void* v) { if(k>=max_keys) return EINVAL; register_main(); values[k]=v; return 0; }
_LIBCPP_END_NAMESPACE_STD
