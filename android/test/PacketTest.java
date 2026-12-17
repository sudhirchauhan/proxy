package test.home.dnslab;
import java.io.ByteArrayOutputStream;
import java.util.Arrays;

final class PacketTest {
    private static byte[] question(String name) {
        ByteArrayOutputStream b=new ByteArrayOutputStream();
        b.writeBytes(new byte[]{0,1,1,0,0,1,0,0,0,0,0,0});
        for(String label:name.split("[.]")){b.write(label.length()); b.writeBytes(label.getBytes());}
        b.writeBytes(new byte[]{0,0,1,0,1});
        return b.toByteArray();
    }
    public static void main(String[] args) {
        byte[] q=question("School.Test");
        assert DnsPacket.synthetic(q);
        assert !DnsPacket.synthetic(question("bank.example"));
        assert !DnsPacket.synthetic(question("test.other"));
        byte[] input=new byte[28+q.length];
        input[0]=0x45;input[9]=17;input[12]=10;input[15]=3;
        input[16]=(byte)198;input[17]=18;input[19]=1;
        DnsPacket.put(input,2,input.length);
        DnsPacket.put(input,20,32001);
        DnsPacket.put(input,22,53);
        DnsPacket.put(input,24,input.length-20);
        System.arraycopy(q,0,input,28,q.length);
        assert Arrays.equals(DnsPacket.request(input,input.length),q);
        assert DnsPacket.request(input,input.length-1)==null;
        byte[] answer=DnsPacket.reply(input,DnsPacket.refused(q));
        assert DnsPacket.u16(answer,20)==53 && DnsPacket.u16(answer,22)==32001;
        assert answer[12]==input[16] && answer[16]==10 && (answer[31]&15)==5;
        int sum=0;
        for(int i=0;i<20;i+=2)sum+=DnsPacket.u16(answer,i);
        while (sum>65535)sum=(sum&65535)+(sum>>16);
        assert sum==65535;
        input[9]=6;
        assert DnsPacket.request(input,input.length)==null;
        System.out.println("Android packet checks passed");
    }
}
