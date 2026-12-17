package test.home.dnslab;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.text.InputType;
import android.view.WindowManager;
import android.widget.*;

public final class Setup extends Activity {
    private EditText invitation;
    private TextView status;
    private Button connect;
    private String pending;
    private final Runnable refresh = new Runnable() {
        public void run() {
            status.setText(LabVPN.status);
            connect.setEnabled(!LabVPN.active);
            status.postDelayed(this, 650);
        }
    };

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        ScrollView scroll = new ScrollView(this);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int gap = (int)(24 * getResources().getDisplayMetrics().density);
        layout.setPadding(gap, gap*2, gap, gap);
        scroll.addView(layout);
        TextView title = new TextView(this);
        title.setText("HomeShield Lab");
        title.setTextSize(30);
        title.setTextColor(0xff10644e);
        layout.addView(title);
        TextView info = new TextView(this);
        info.setTextSize(17);
        info.setText("Private Android test devices only\n\nPaste your one-time setup link. This local VPN sends synthetic test DNS to the lab. Other system DNS will be unavailable until you disconnect. It can replace another VPN.\n\nThe trial ends after 15 minutes. A new invitation is needed to reconnect.\n");
        layout.addView(info);
        invitation = new EditText(this);
        invitation.setSingleLine(true);
        invitation.setHint("Private setup link");
        invitation.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        invitation.setSaveEnabled(false);
        invitation.setImportantForAutofill(EditText.IMPORTANT_FOR_AUTOFILL_NO);
        layout.addView(invitation);
        connect = new Button(this);
        connect.setText("Connect and check DNS");
        connect.setOnClickListener(v -> {
            String link = invitation.getText().toString().trim();
            if (!link.matches("https://dns[.]home[.]test:19443/enroll#[a-z2-7]{52}")) {
                invitation.setError("Paste a complete HomeShield lab invitation.");
                return;
            }
            pending = link.substring(link.indexOf('#') + 1);
            Intent consent = VpnService.prepare(this);
            if (consent == null) startTrial(); else startActivityForResult(consent, 1);
        });
        layout.addView(connect);
        Button stop = new Button(this);
        stop.setText("Disconnect");
        stop.setOnClickListener(v -> stopService(new Intent(this, LabVPN.class)));
        layout.addView(stop);
        status = new TextView(this);
        status.setTextSize(17);
        status.setPadding(0,gap,0,0);
        layout.addView(status);
        setContentView(scroll);
    }
    @Override protected void onStart() { super.onStart(); refresh.run(); }
    @Override protected void onStop() { status.removeCallbacks(refresh); super.onStop(); }
    @Override protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        if (code == 1 && result == RESULT_OK && pending != null) startTrial();
    }
    private void startTrial() {
        invitation.setText("");
        startForegroundService(new Intent(this,LabVPN.class).putExtra("invite",pending));
        pending = null;
    }
}
