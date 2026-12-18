#include <jni.h>
int vay_client_run(const char *domain,const char *resolver,const char *psk_hex,int socks_port);
void vay_client_stop(void);
JNIEXPORT jint JNICALL Java_id_embeng_vaydns_MainActivity_nativeRun(JNIEnv *env,jobject thiz,jstring domain,jstring resolver,jstring psk,jint port){
  (void)thiz;
  const char *d=(*env)->GetStringUTFChars(env,domain,NULL);
  const char *r=(*env)->GetStringUTFChars(env,resolver,NULL);
  const char *p=(*env)->GetStringUTFChars(env,psk,NULL);
  int rc=vay_client_run(d,r,p,port);
  (*env)->ReleaseStringUTFChars(env,domain,d);
  (*env)->ReleaseStringUTFChars(env,resolver,r);
  (*env)->ReleaseStringUTFChars(env,psk,p);
  return rc;
}
JNIEXPORT void JNICALL Java_id_embeng_vaydns_MainActivity_nativeStop(JNIEnv *env,jobject thiz){(void)env;(void)thiz;vay_client_stop();}
