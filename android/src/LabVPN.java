package test.home.dnslab;

import android.app.*;
import android.content.Intent;
import android.net.*;
import android.os.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.*;
import javax.net.ssl.HttpsURLConnection;
import org.json.JSONObject;

public final class LabVPN extends VpnService {
    private static final String BASE="https://dns.home.test:19443";
    static volatile String status="Disconnected";
    static volatile boolean active;
    private final ExecutorService pool=Executors.newFixedThreadPool(2);
    private final Handler clock=new Handler(Looper.getMainLooper());
    private volatile ParcelFileDescriptor tunnel;
    private volatile boolean stopped;
    private Network underlying;
    private String endpoint, key;

    @Override public int onStartCommand(Intent data,int flags,int id) {
        if (active) return START_NOT_STICKY;
        active=true;
        NotificationManager manager=getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel("trial","DNS trial",NotificationManager.IMPORTANCE_LOW));
        PendingIntent open=PendingIntent.getActivity(this,0,new Intent(this,Setup.class),PendingIntent.FLAG_IMMUTABLE);
        startForeground(1,new Notification.Builder(this,"trial")
            .setSmallIcon(android.R.drawable.ic_lock_lock).setContentTitle("HomeShield DNS lab")
            .setContentText("Synthetic DNS only. Tap to disconnect.").setContentIntent(open).setOngoing(true).build());
        status="Connecting to the private resolver…";
        underlying=getSystemService(ConnectivityManager.class).getActiveNetwork();
        clock.postDelayed(this::stopSelf,15*60*1000);
        pool.execute(()->{
            try {
                String invite=data.getStringExtra("invite");
                endpoint=api("claim",invite,new JSONObject().put("Platform","companion")).getString("Endpoint");
                if (!endpoint.matches("https://dns[.]home[.]test:19443/d/[a-z2-7]{52}/dns-query")) throw new IOException();
                key=new URL(endpoint).getPath().split("/")[2];
                if (stopped) return;
                tunnel=new Builder().setSession("HomeShield DNS lab").setBlocking(true).setMtu(1500)
                    .addAddress("198.18.0.2",32).addDnsServer("198.18.0.1").addRoute("198.18.0.1",32)
                    .allowFamily(android.system.OsConstants.AF_INET6).setUnderlyingNetworks(new Network[]{underlying}).establish();
                if (tunnel==null) throw new IOException();
                if (stopped) {tunnel.close();return;}
                status="Checking the Android DNS route…";
                pool.execute(this::verify);
                forward();
            } catch(Exception e) {
                if(!stopped) fail("Disconnected. Check the invitation, lab route and certificate. Request another link if already used.");
            }
        });
        return START_NOT_STICKY;
    }

    private byte[] post(String address,String token,byte[] data) throws Exception {
        HttpsURLConnection c=(HttpsURLConnection)underlying.openConnection(new URL(address),java.net.Proxy.NO_PROXY);
        try {
            c.setConnectTimeout(4000);c.setReadTimeout(5000);
            c.setInstanceFollowRedirects(false);c.setUseCaches(false);
            c.setRequestMethod("POST");c.setDoOutput(true);
            c.setRequestProperty("Content-Type",token==null?"application/dns-message":"application/json");
            if(token!=null)c.setRequestProperty("Authorization","Bearer "+token);
            try(OutputStream out=c.getOutputStream()){out.write(data);}
            if(c.getResponseCode()!=200)throw new IOException();
            try(InputStream in=c.getInputStream()){
                ByteArrayOutputStream bytes=new ByteArrayOutputStream();
                byte[] buf=new byte[1024];int n;
                while((n=in.read(buf))!=-1){if(bytes.size()+n>8192)throw new IOException();bytes.write(buf,0,n);}
                return bytes.toByteArray();
            }
        } finally { c.disconnect(); }
    }
    private JSONObject api(String action,String token,JSONObject data) throws Exception {
        byte[] response=post(BASE+"/api/"+action,token,data.toString().getBytes(StandardCharsets.UTF_8));
        return new JSONObject(new String(response,StandardCharsets.UTF_8));
    }
    private void forward() throws Exception {
        byte[] packet=new byte[1500];
        try(FileInputStream in=new FileInputStream(tunnel.getFileDescriptor());
            FileOutputStream out=new FileOutputStream(tunnel.getFileDescriptor())) {
            while(!stopped){
                int n=in.read(packet);
                if(n<0)throw new EOFException();
                byte[] q=DnsPacket.request(packet,n);
                if(q==null)continue;
                byte[] a=DnsPacket.synthetic(q)?post(endpoint,null,q):DnsPacket.refused(q);
                if(a.length<12||a.length>1472||a[0]!=q[0]||a[1]!=q[1]||(a[2]&0x80)==0)continue;
                out.write(DnsPacket.reply(packet,a));
            }
        }
    }
    private void verify(){
        try {
            Thread.sleep(900);
            String nonce=api("check",key,new JSONObject()).getString("Nonce");
            if(!nonce.matches("[0-9a-f]{32}"))throw new IOException();
            String ip=InetAddress.getByName(nonce+".check.test").getHostAddress();
            if(!"192.0.2.99".equals(ip)&&!InetAddress.getByName("2001:db8::99").getHostAddress().equals(ip)) throw new IOException();
            try {InetAddress.getAllByName(nonce+".probe.phishing.test");throw new IOException();}
            catch(UnknownHostException expected){}
            if(!api("result",key,new JSONObject().put("Nonce",nonce)).getBoolean("Passed")) throw new IOException();
            if(!stopped)status="Verified on this Android DNS route. Disconnect after the test.";
        } catch(Exception e){if(!stopped)fail("Cannot verify DNS. The trial stopped. Check the system DNS mode and ask for a new link.");}
    }
    private void fail(String reason){status=reason;stopSelf();}
    @Override public void onDestroy(){
        stopped=true;
        clock.removeCallbacksAndMessages(null);
        try{if(tunnel!=null)tunnel.close();}catch(IOException ignored){}
        pool.shutdownNow();
        active=false;
        if(!status.startsWith("Cannot")&&!status.startsWith("Disconnected."))status="Disconnected";
        super.onDestroy();
    }
}
