package test.home.dnslab;

import java.util.Arrays;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

// Only IPv4 UDP traffic to the single virtual resolver is routed to this TUN.
final class DnsPacket {
    static int u16(byte[] b, int i) {return (b[i]&255)*256+(b[i+1]&255);}
    static void put(byte[] b,int i,int value){b[i]=(byte)(value>>8); b[i+1]=(byte)value;}
    static byte[] request(byte[] b,int n) {
        if (n<45 || b[0]!=0x45 || u16(b,2)!=n || (u16(b,6)&0x3fff)!=0 || b[9]!=17 ||
            u16(b,16)!=0xc612 || u16(b,18)!=1 || u16(b,22)!=53 || u16(b,24)!=n-20) return null;
        if (u16(b,32)!=1 || (b[30]&0x80)!=0) return null;
        return Arrays.copyOfRange(b,28,n);
    }
    static boolean synthetic(byte[] q) {
        int i=12;
        String last="";
        while(i<q.length && q[i]!=0) {
            int size=q[i++]&255;
            if (size>63 || i+size>=q.length) return false;
            last=new String(q,i,size,StandardCharsets.US_ASCII).toLowerCase(Locale.ROOT);
            i+=size;
        }
        return i+5<=q.length && (last.equals("test") || last.equals("fixture")) &&
            (u16(q,i+1)==1 || u16(q,i+1)==28) && u16(q,i+3)==1;
    }
    static byte[] refused(byte[] q) {
        byte[] answer=q.clone();
        answer[2]=(byte)0x81; answer[3]=(byte)0x85;
        return answer;
    }
    static byte[] reply(byte[] req,byte[] answer) {
        byte[] b=new byte[28+answer.length];
        b[0]=0x45; b[8]=64; b[9]=17;
        put(b,2,b.length);
        System.arraycopy(req,16,b,12,4);
        System.arraycopy(req,12,b,16,4);
        put(b,20,53); put(b,22,u16(req,20)); put(b,24,b.length-20);
        int sum=0;
        for(int i=0;i<20;i+=2) sum+=u16(b,i);
        while(sum>65535) sum=(sum&65535)+(sum>>16);
        put(b,10,~sum);
        System.arraycopy(answer,0,b,28,answer.length);
        return b;
    }
}
