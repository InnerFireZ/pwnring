package com.bako.ringlab;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.NotificationManager;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.provider.Settings;
import android.text.Editable;
import android.text.InputFilter;
import android.text.InputType;
import android.text.SpannableString;
import android.text.TextWatcher;
import android.text.style.ForegroundColorSpan;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodManager;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.SeekBar;
import android.widget.Spinner;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;
import java.util.ArrayList;
import java.util.Locale;
import org.json.JSONObject;

public final class MainActivity extends Activity {
    private static final int BG = 0xff000000, CARD = 0xff000000, BORDER = 0xff56202c;
    private static final int TEXT = 0xffdedbd9, MUTED = 0xffa59da0, ACCENT = 0xffff1744;
    private static final int SURFACE = 0xff120c0f, SURFACE_2 = 0xff221821, HAIRLINE = 0xff38222c;
    private static final int PERMISSIONS = 41, ENABLE_BT = 42, IMPORT_HID_TXT = 43;
    private static final String[] BUTTON_PRESSES = {"single", "double", "hold"};
    private static final String[] ACTIONS = {"speed", "pause", "next", "preset", "battery", "clock", "notification", "red", "green", "none"};
    private static final String[] ACTION_LABELS = {"Cycle scroll speed", "Play / pause media", "Next track", "Show saved message", "Show battery", "Show time", "Show last notification", "Blink red indicator", "Blink green indicator", "Do nothing"};
    private RingService service;
    private SharedPreferences prefs;
    private boolean bound, pendingConnect, refreshing;
    private LinearLayout root;
    private RingPreview preview;
    private TextView status, battery, batteryDetail, device, displayMode, feedback, count, speedLabel;
    private TextView draftPreview, textAvailability, internalLedAvailability;
    private TextView presetLabel, buttonAvailability, lastButton, ledAvailability, accessLabel, connectionHint, ownerHint, batteryLow, notificationLedStatus, hogpHint;
    private EditText message;
    private Button internalStart,internalStop;
    private Spinner ledTypeSpinner;
    private SeekBar speed;
    private Switch notifications, ledsOnly, buttonLock, autoConnect, notificationLeds, flipDisplay;
    private Button connect, ownerAction, show, scroll, stop, savePreset, ledsOff, access, openBtSettings;
    private TextView hidStatus, hidAccess;
    private Button hidUpload, hidPhone, hidHost, hidArm, hidDisarm, hidTemplate, hidCancel, hidExit, hidReboot;
    private LinearLayout hidAdvanced;
    private EditText hidNameEditor,hidSourceEditor,hidUrlEditor;
    private Spinner hidTargetEditor;
    private String hidAutoTemplate;
    private ArrayAdapter<String> hidTemplateAdapter;
    private final ArrayList<String> hidTemplateNames = new ArrayList<>();
    private final ArrayList<String> hidSpinnerItems = new ArrayList<>(java.util.Arrays.asList("Android", "Linux", "Windows 10 / 11", "Apple (iOS)"));
    private int hidOsPosition = HidScript.LINUX - 1;
    private final Spinner[] buttonActions = new Spinner[3];
    private final Button[] tabs = new Button[5];
    private final LinearLayout[] panels = new LinearLayout[5];
    private final ArrayList<Button> speedButtons = new ArrayList<>();

    private final ServiceConnection connection = new ServiceConnection() {
        @Override public void onServiceConnected(ComponentName name, IBinder binder) {
            service = ((RingService.LocalBinder) binder).getService();
            service.setListener(() -> runOnUiThread(() -> refresh()));
            refresh();
            if(service.shouldStartAutomatically())pendingConnect=true;
            if (pendingConnect) connectRequested();
        }
        @Override public void onServiceDisconnected(ComponentName name) {
            service = null;
            refresh();
        }
    };

    @Override public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences("ringlab", MODE_PRIVATE);
        getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        if (Build.VERSION.SDK_INT >= 30) getWindow().setDecorFitsSystemWindows(false);
        buildUi();
        preview.setTouchTraining(getIntent().getBooleanExtra("pwnring_touch_training",false));
        preview.setPatternModel(getIntent().getBooleanExtra("pwnring_pattern_model",true));
        refresh();
    }

    @Override public boolean dispatchTouchEvent(MotionEvent event) {
        if(preview!=null)preview.traceActivityTouch(event);
        return super.dispatchTouchEvent(event);
    }

    @Override protected void onStart() {
        super.onStart();
        bound = bindService(new Intent(this, RingService.class), connection, Context.BIND_AUTO_CREATE);
        if (!bound) toast("Unable to start the ring connection service.");
    }

    @Override protected void onResume() {
        super.onResume();
        refresh();
    }

    @Override protected void onStop() {
        preview.clearTextPreview();
        if (service != null) {service.setListener(null);}
        if (bound) unbindService(connection);
        bound = false;
        service = null;
        super.onStop();
    }

    private void buildUi() {
        root = column();
        root.setBackgroundColor(BG);
        root.setPadding(dp(20), dp(12), dp(20), dp(12));
        root.setOnApplyWindowInsetsListener((view, insets) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                Insets bars = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                Insets keyboard = insets.getInsets(WindowInsets.Type.ime());
                root.setPadding(dp(20) + bars.left, dp(12) + bars.top, dp(20) + bars.right, dp(8) + Math.max(bars.bottom, keyboard.bottom));
            } else {
                root.setPadding(dp(20) + insets.getSystemWindowInsetLeft(), dp(12) + insets.getSystemWindowInsetTop(), dp(20) + insets.getSystemWindowInsetRight(), dp(8) + insets.getSystemWindowInsetBottom());
            }
            return insets;
        });
        setContentView(root);
        root.requestApplyInsets();

        LinearLayout header = row();
        LinearLayout brand = column();
        TextView wordmark = text("PWNRing", 23, TEXT);
        SpannableString brandName = new SpannableString("PWNRing");
        brandName.setSpan(new ForegroundColorSpan(ACCENT), 0, 3, 0);
        wordmark.setText(brandName);
        wordmark.setTypeface(Typeface.create("sans-serif", Typeface.BOLD));
        wordmark.setLetterSpacing(.03f);
        brand.addView(wordmark);
        TextView subtitle = text("YOUR RING. YOUR PAYLOAD.", 8, MUTED);
        subtitle.setLetterSpacing(.18f);
        brand.addView(subtitle);
        header.addView(brand, new LinearLayout.LayoutParams(0, -2, 1));
        connect = button("Connect", true);
        connect.setOnClickListener(v -> {
            if (service != null && service.isReady()) {
                pendingConnect = false;
                service.disconnect();
            } else {
                pendingConnect = true;
                connectRequested();
            }
        });
        header.addView(connect, new LinearLayout.LayoutParams(dp(96), dp(42)));
        LinearLayout.LayoutParams headerParams = new LinearLayout.LayoutParams(-1, -2);
        headerParams.bottomMargin = dp(16);
        root.addView(header, headerParams);

        ScrollView viewport = new ScrollView(this);
        viewport.setFillViewport(true);
        viewport.setClipToPadding(false);
        viewport.setVerticalScrollBarEnabled(false);
        root.addView(viewport, new LinearLayout.LayoutParams(-1, 0, 1));
        LinearLayout content = column();
        viewport.addView(content, new ScrollView.LayoutParams(-1, -2));

        LinearLayout deviceCard = card();
        LinearLayout deviceRow = row();
        LinearLayout deviceInfo = column();
        device = text("Ring", 10, MUTED);
        device.setLetterSpacing(.14f);
        deviceInfo.addView(device);
        status = text("Disconnected", 16, TEXT);
        status.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        status.setPadding(0, dp(2), dp(8), 0);
        deviceInfo.addView(status);
        deviceRow.addView(deviceInfo, new LinearLayout.LayoutParams(0, -2, 1));
        LinearLayout batteryInfo = column();
        batteryInfo.setGravity(Gravity.END);
        battery = text("—%", 17, TEXT);
        battery.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        battery.setContentDescription("Ring battery percentage unavailable");
        batteryInfo.addView(battery);
        batteryDetail = text("", 11, MUTED);
        batteryDetail.setGravity(Gravity.END);
        batteryDetail.setVisibility(View.GONE);
        batteryInfo.addView(batteryDetail);
        deviceRow.addView(batteryInfo);
        deviceCard.addView(deviceRow);
        LinearLayout connectionActions=row();
        autoConnect=new Switch(this);
        autoConnect.setText("Auto-connect");autoConnect.setTextColor(TEXT);autoConnect.setTextSize(13);autoConnect.setMinHeight(dp(40));
        autoConnect.setOnCheckedChangeListener((button,checked)->{
            if(!refreshing && service!=null){service.setAutoConnectEnabled(checked);if(checked && !service.isReady()){pendingConnect=true;connectRequested();}}
        });
        connectionActions.addView(autoConnect,new LinearLayout.LayoutParams(0,dp(40),1));
        hidReboot=button("Reboot",false);
        hidReboot.setContentDescription("Reboot ring");
        hidReboot.setOnClickListener(v->new AlertDialog.Builder(this)
                .setTitle("Reboot ring?")
                .setMessage("This clears the uploaded HID script and current owner session. The ring must reconnect and owner access may need confirmation again.")
                .setNegativeButton("Cancel",null)
                .setPositiveButton("Reboot",(dialog,which)->{if(service!=null)service.rebootRing();})
                .show());
        LinearLayout.LayoutParams rebootParams=new LinearLayout.LayoutParams(dp(92),dp(40));rebootParams.leftMargin=dp(8);
        hidReboot.setLayoutParams(rebootParams);
        connectionActions.addView(hidReboot);
        LinearLayout.LayoutParams actionsParams=new LinearLayout.LayoutParams(-1,-2);actionsParams.topMargin=dp(6);
        deviceCard.addView(connectionActions,actionsParams);
        connectionHint=body(deviceCard,"");
        connectionHint.setVisibility(View.GONE);
        ownerHint=body(deviceCard,"Owner access is checked automatically.");
        ownerHint.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        hogpHint=body(deviceCard,"Owner denied? In Bluetooth settings set Input device OFF for the ring, then Restore owner access and hold the ring button 2 seconds.");
        hogpHint.setTextColor(ACCENT);
        openBtSettings=button("Open Bluetooth settings",false);
        openBtSettings.setOnClickListener(v->startActivity(new Intent(android.provider.Settings.ACTION_BLUETOOTH_SETTINGS)));
        ownerAction=button("Restore owner access",true);
        ownerAction.setOnClickListener(v->{if(service!=null)service.recoverOwnerAccess();});
        LinearLayout.LayoutParams ownerParams=new LinearLayout.LayoutParams(-1,dp(44));ownerParams.topMargin=dp(8);
        ownerAction.setLayoutParams(ownerParams);
        deviceCard.addView(ownerAction);
        deviceCard.addView(openBtSettings,new LinearLayout.LayoutParams(-1,dp(42)));
        batteryLow=body(deviceCard,"Battery low. Charge your ring soon.");batteryLow.setTextColor(ACCENT);
        Button firmwareSetup = button("Ring setup", false);
        firmwareSetup.setContentDescription("Open ring connection and firmware setup");
        firmwareSetup.setOnClickListener(v -> openFirmwareSetup());
        LinearLayout.LayoutParams setupParams = new LinearLayout.LayoutParams(-1, dp(44));
        setupParams.topMargin = dp(8);
        firmwareSetup.setLayoutParams(setupParams);
        deviceCard.addView(firmwareSetup);
        content.addView(deviceCard);

        preview = new RingPreview(this);
        preview.setPlacementAction(()->{if(service!=null)service.placementBootText();});
        content.addView(preview, new LinearLayout.LayoutParams(-1, dp(180)));
        displayMode = text("PLACE RING TO PREVIEW", 9, MUTED);
        displayMode.setLetterSpacing(.16f);
        displayMode.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams modeParams = new LinearLayout.LayoutParams(-1, dp(24));
        modeParams.bottomMargin = dp(10);
        content.addView(displayMode, modeParams);

        LinearLayout tabRow = row();
        tabRow.setPadding(dp(4), dp(4), dp(4), dp(4));
        tabRow.setBackground(shape(SURFACE, SURFACE, 14));
        String[] labels = {"Keyboard", "Text", "Button", "LEDs", "Alerts"};
        for (int i = 0; i < tabs.length; i++) {
            final int index = i;
            final Button tab = button(labels[i], false);
            tabs[i] = tab;
            tab.setMaxLines(1);
            tab.setTextSize(12);
            // shrink-to-fit: narrow-phone cells clip "Keyboard" at 12sp (verified on OnePlus); autosize proved unreliable
            tab.post(() -> {
                float avail = tab.getWidth() - tab.getPaddingLeft() - tab.getPaddingRight();
                android.text.TextPaint paint = new android.text.TextPaint(tab.getPaint());
                float px = tab.getTextSize();
                float step = getResources().getDisplayMetrics().scaledDensity;
                while (px > step * 7 && paint.measureText(tab.getText().toString()) > avail) {
                    px -= step;
                    paint.setTextSize(px);
                    tab.setTextSize(px / step);
                }
            });
            tab.setPadding(dp(2), 0, dp(2), 0);
            tab.setOnClickListener(v -> selectTab(index));
            tabRow.addView(tab, new LinearLayout.LayoutParams(0, dp(44), 1));
        }
        LinearLayout.LayoutParams tabParams = new LinearLayout.LayoutParams(-1, -2);
        tabParams.bottomMargin = dp(14);
        content.addView(tabRow, tabParams);
        FrameLayout panelContainer = new FrameLayout(this);
        content.addView(panelContainer, new LinearLayout.LayoutParams(-1, -2));
        for (int i = 0; i < panels.length; i++) {
            panels[i] = column();
            panelContainer.addView(panels[i], new FrameLayout.LayoutParams(-1, -2));
        }
        buildText();
        buildButton();
        buildLeds();
        buildNotifications();
        buildHidScripts();
        feedback = text("", 12, MUTED);
        feedback.setPadding(dp(4), dp(2), dp(4), dp(16));
        feedback.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        content.addView(feedback);
        selectTab(0);
    }

    private void openFirmwareSetup() {
        pendingConnect=false;
        if(service!=null&&!service.prepareForFirmwareSetup()){toast(service.getLastEvent());return;}
        startActivity(new Intent(this,FirmwareActivity.class));
    }

    private void buildText() {
        LinearLayout composer = card();
        title(composer, "Ring text", null);
        message = new EditText(this);
        message.setTextColor(TEXT);
        message.setHintTextColor(MUTED);
        message.setHint("HELLO FROM YOUR RING");
        message.setTextSize(18);
        message.setTypeface(Typeface.MONOSPACE);
        message.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        message.setFilters(new InputFilter[]{new InputFilter.LengthFilter(25)});
        message.setMinLines(2);
        message.setMaxLines(3);
        message.setGravity(Gravity.TOP | Gravity.START);
        message.setPadding(dp(14), dp(14), dp(14), dp(14));
        message.setBackground(shape(BG, BORDER, 12));
        message.setContentDescription("Message, up to 25 characters");
        composer.addView(message, new LinearLayout.LayoutParams(-1, -2));
        count = text("", 11, MUTED);
        count.setGravity(Gravity.END);
        count.setPadding(0, dp(7), 0, dp(10));
        composer.addView(count);
        draftPreview = body(composer, "");
        textAvailability = body(composer, "");
        message.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int before, int after) { }
            @Override public void onTextChanged(CharSequence s, int start, int before, int after) {
                count.setText(s.length() + " / 25");
                String value = Protocol.normalize(s.toString());
                draftPreview.setText(value.isEmpty() ? "" : "Preview · " + value.substring(0, Math.min(5, value.length())));
                draftPreview.setVisibility(value.isEmpty() ? View.GONE : View.VISIBLE);
                prefs.edit().putString("draft", s.toString()).apply();
            }
            @Override public void afterTextChanged(Editable value) { }
        });
        String draft=prefs.getString("draft", "1337");
        if("hello".equalsIgnoreCase(draft)||"HELLO FROM YOUR RING".equalsIgnoreCase(draft))draft="1337"; // legacy default migration
        message.setText(draft);
        message.setTextSize(17);
        message.setPadding(dp(14), dp(13), dp(14), dp(13));
        message.setBackground(shape(0xff1a1116, HAIRLINE, 12));
        LinearLayout sendRow = row();
        show = button("Show first 5", false);
        scroll = button("Scroll message", true);
        show.setOnClickListener(v -> sendMessage(false));
        scroll.setOnClickListener(v -> sendMessage(true));
        addPair(sendRow, show, scroll);
        composer.addView(sendRow);
        flipDisplay=new Switch(this);
        flipDisplay.setText("Flip display (other hand)");flipDisplay.setTextColor(TEXT);flipDisplay.setTextSize(15);flipDisplay.setMinHeight(dp(56));
        flipDisplay.setOnCheckedChangeListener((button,checked)->{if(!refreshing&&service!=null)service.setDisplayFlip(checked);});
        composer.addView(flipDisplay);
        LinearLayout secondary = row();
        savePreset = button("Save for button", false);
        savePreset.setOnClickListener(v -> {
            String value = validMessage();
            if (value != null && service != null) {
                service.setPreset(value);
                refresh();
                toast("Saved for the ring button.");
            }
        });
        stop = button("Stop", false);
        stop.setOnClickListener(v -> {
            if (preview.hasLocalTextPreview()) {
                preview.clearTextPreview();
                refresh();
            } else if (service != null) service.stopText();
        });
        addPair(secondary, savePreset, stop);
        LinearLayout.LayoutParams secondaryParams = new LinearLayout.LayoutParams(-1, -2);
        secondaryParams.topMargin = dp(8);
        composer.addView(secondary, secondaryParams);
        panels[1].addView(composer);

        LinearLayout speedCard = card();
        title(speedCard, "Find your rhythm", "Pause between scrolling frames. Lower means faster.");
        speedLabel = text("0.10 s pause", 21, ACCENT);
        speedCard.addView(speedLabel);
        speed = new SeekBar(this);
        speed.setMax(1000);
        speed.setMinHeight(dp(48));
        speed.setProgressTintList(ColorStateList.valueOf(ACCENT));
        speed.setThumbTintList(ColorStateList.valueOf(ACCENT));
        speed.setContentDescription("Scrolling pause in milliseconds, zero is fastest");
        speed.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
            @Override public void onProgressChanged(SeekBar bar, int progress, boolean fromUser) { updateSpeedLabel(progress); }
            @Override public void onStartTrackingTouch(SeekBar bar) { }
            @Override public void onStopTrackingTouch(SeekBar bar) { if (service != null) service.setPauseMs(bar.getProgress()); }
        });
        speedCard.addView(speed, new LinearLayout.LayoutParams(-1, dp(48)));
        LinearLayout quick = row();
        String[] labels = {"Fast", "Read", "Slow"};
        int[] pauses = {0, 100, 650};
        for (int i = 0; i < labels.length; i++) {
            final int pause = pauses[i];
            Button choice = button(labels[i], false);
            choice.setContentDescription(labels[i] + ", " + pause + " milliseconds between frames");
            choice.setOnClickListener(v -> { if (service != null) service.setPauseMs(pause); });
            speedButtons.add(choice);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(48), 1);
            if (i > 0) lp.leftMargin = dp(8);
            quick.addView(choice, lp);
        }
        speedCard.addView(quick);
        panels[1].addView(speedCard);
    }

    private void buildButton() {
        LinearLayout card = card();
        title(card, "Button shortcuts", null);
        buttonAvailability = body(card, "");
        buttonLock=new Switch(this);
        buttonLock.setText("Lock ring button");
        buttonLock.setTextColor(TEXT);
        buttonLock.setTextSize(15);
        buttonLock.setMinHeight(dp(56));
        buttonLock.setOnCheckedChangeListener((button,checked)->{if(!refreshing&&service!=null)service.setButtonLocked(checked);});
        card.addView(buttonLock,new LinearLayout.LayoutParams(-1,-2));
        String[] pressLabels = {"Single tap", "Double tap", "Press & hold"};
        for (int i = 0; i < buttonActions.length; i++) {
            final int index = i;
            TextView label = text(pressLabels[i], 13, MUTED);
            label.setPadding(0, dp(14), 0, dp(4));
            card.addView(label);
            Spinner spinner = new Spinner(this);
            ArrayAdapter<String> adapter = new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item, ACTION_LABELS);
            spinner.setAdapter(adapter);
            spinner.setBackground(shape(BG, BORDER, 10));
            spinner.setPadding(dp(8), 0, dp(8), 0);
            spinner.setContentDescription(pressLabels[i] + " action");
            spinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
                @Override public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                    if (!refreshing && service != null && !ACTIONS[position].equals(service.getButtonAction(BUTTON_PRESSES[index]))) {
                        service.setButtonAction(BUTTON_PRESSES[index], ACTIONS[position]);
                    }
                }
                @Override public void onNothingSelected(AdapterView<?> parent) { }
            });
            buttonActions[i] = spinner;
            card.addView(spinner, new LinearLayout.LayoutParams(-1, dp(52)));
        }
        lastButton = body(card, "No button press yet.");
        lastButton.setPadding(0, dp(16), 0, 0);
        panels[2].addView(card);
        LinearLayout saved = card();
        title(saved, "Your saved message", "Choose “Show saved message” above to put it on your ring.");
        presetLabel = text("", 16, ACCENT);
        saved.addView(presetLabel);
        body(saved, "Edit and save your message in the Text tab.");
        panels[2].addView(saved);
    }

    private void buildLeds() {
        LinearLayout card = card();
        title(card, "Outer indicators", null);
        ledAvailability = body(card, "Connect your ring to check LED availability.");
        internalLedAvailability=body(card,"");
        sectionLabel(card,"Time");
        Spinner ledTime=new Spinner(this);
        ledTime.setContentDescription("LED effect time");
        ledTime.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,new String[]{"1 second","5 seconds","20 seconds","60 seconds"}));
        card.addView(ledTime);
        sectionLabel(card,"Type");
        ledTypeSpinner=new Spinner(this);
        ledTypeSpinner.setContentDescription("LED effect type");
        ledTypeSpinner.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,
                new String[]{"All 4 LEDs · alternating","Outer red/green · alternating","Inner · red steady","Inner · green steady","Inner · red blink","Inner · green blink","Inner · red/green alternating","Inner · pulse","Inner · all LEDs"}));
        ledTypeSpinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(AdapterView<?> parent, View view, int position, long id) { refresh(); }
            @Override public void onNothingSelected(AdapterView<?> parent) { }
        });
        card.addView(ledTypeSpinner);
        sectionLabel(card,"Interval");
        Spinner ledInterval=new Spinner(this);
        ledInterval.setContentDescription("LED effect interval");
        ledInterval.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,new String[]{"500 ms","1 second"}));
        card.addView(ledInterval);
        LinearLayout actions=row();internalStart=button("Start",true);internalStop=button("Stop",false);
        internalStart.setOnClickListener(v->{
            if(service==null)return;
            service.startLedEffect(new int[]{1,5,20,60}[ledTime.getSelectedItemPosition()],ledTypeSpinner.getSelectedItemPosition(),ledInterval.getSelectedItemPosition()==0?500:1000);
        });
        internalStop.setOnClickListener(v->{if(service!=null)service.stopLedEffect();});
        addPair(actions,internalStart,internalStop);
        card.addView(actions);
        ledsOnly=new Switch(this);
        ledsOnly.setText("LEDs only");
        ledsOnly.setTextColor(TEXT);
        ledsOnly.setTextSize(15);
        ledsOnly.setMinHeight(dp(56));
        ledsOnly.setOnCheckedChangeListener((button,checked)->{if(!refreshing&&service!=null)service.setLedOnly(checked);});
        card.addView(ledsOnly,new LinearLayout.LayoutParams(-1,-2));
        ledsOff = button("Outer indicators off", false);
        ledsOff.setOnClickListener(v -> { if (service != null) service.ledsOff(); });
        LinearLayout.LayoutParams offParams = new LinearLayout.LayoutParams(-1, dp(48));
        offParams.topMargin = dp(8);
        card.addView(ledsOff, offParams);
        panels[3].addView(card);
    }

    private int internalLedMode() {
        int selection=ledTypeSpinner==null?-1:ledTypeSpinner.getSelectedItemPosition();
        int mode=selection>=2?selection-1:-1;
        if(mode>=1&&mode<=5)return mode;
        return mode>=6&&service!=null&&service.supportsInternalLedMode(mode)?mode:-1;
    }

    private void buildNotifications() {
        LinearLayout lights=card();
        title(lights,"Notification lights","One blink per second. Both colors alternate when needed.");
        notificationLeds=new Switch(this);notificationLeds.setText("Notification LEDs");notificationLeds.setTextColor(TEXT);notificationLeds.setTextSize(15);notificationLeds.setMinHeight(dp(56));
        notificationLeds.setOnCheckedChangeListener((button,checked)->{if(!refreshing && service!=null)service.setNotificationLedsEnabled(checked);});
        lights.addView(notificationLeds,new LinearLayout.LayoutParams(-1,-2));
        body(lights,"Green: message notifications. Red: Protect+ alerts or missed calls. Protect+ monitoring status is ignored.");
        body(lights,"Stops after five minutes, or sooner when alerts are cleared. A new alert can start a new five-minute window. Text forwarding can stay off. Digits stay dark when no text is active.");
        notificationLedStatus=body(lights,"");panels[4].addView(lights);
        LinearLayout card = card();
        title(card, "Keep the important things close", "See which app needs your attention.");
        notifications = new Switch(this);
        notifications.setText("Forward notifications");
        notifications.setTextColor(TEXT);
        notifications.setTextSize(15);
        notifications.setPadding(0, dp(8), 0, dp(8));
        notifications.setMinHeight(dp(56));
        notifications.setOnCheckedChangeListener((button, checked) -> {
            if (!refreshing && service != null) {
                service.setNotificationsEnabled(checked);
                refresh();
            }
        });
        card.addView(notifications, new LinearLayout.LayoutParams(-1, -2));
        body(card,"Only the app name appears. Notification titles and messages stay private.");
        accessLabel = body(card, "Notification access is not enabled.");
        access = button("Allow notification access", true);
        access.setOnClickListener(v -> {
            try { startActivity(new Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)); }
            catch (android.content.ActivityNotFoundException e) { toast("Notification access settings are unavailable on this phone."); }
        });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, dp(50));
        lp.topMargin = dp(16);
        card.addView(access, lp);
        body(card, "Allow PWNRing in Android settings, then switch forwarding on. Only the app name is sent to your ring over Bluetooth.");
        panels[4].addView(card);
    }

    private void buildHidScripts() {
        LinearLayout card = card();
        title(card, "Keyboard script", "Ducky script typed over a real Bluetooth HID link.");
        sectionLabel(card, "Pairing identity");
        body(card, "Temporary Bluetooth name");
        EditText name = hidField(prefs.getString("hid_name", "PWN_KEYS"), false);
        hidNameEditor=name;
        name.setContentDescription("Temporary Bluetooth pairing name");
        name.setFilters(new InputFilter[]{new InputFilter.LengthFilter(HidScript.MAX_NAME)});
        card.addView(name);
        sectionLabel(card, "Target device");
        Spinner target = new Spinner(this);
        hidTargetEditor=target;
        hidTemplateAdapter=new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item, hidSpinnerItems);
        target.setAdapter(hidTemplateAdapter);
        reloadHidTemplates();
        target.setSelection(Math.max(0, Math.min(3, prefs.getInt("hid_target", HidScript.LINUX) - 1)));
        target.setContentDescription("HID script target operating system");
        card.addView(target, new LinearLayout.LayoutParams(-1, dp(52)));
        sectionLabel(card, "DuckyScript editor");
        body(card, "Keyboard layout: US English");
        EditText source = hidField(prefs.getString("hid_source", HidScript.DEFAULT_SOURCE), true);
        hidSourceEditor=source;
        source.setContentDescription("DuckyScript subset editor");
        source.setFilters(new InputFilter[]{new InputFilter.LengthFilter(HidScript.MAX_SOURCE)});
        source.setMinLines(5);
        source.setOnClickListener(v->showKeyboard(source));
        source.setOnFocusChangeListener((v,focused)->{if(focused)showKeyboard(source);});
        card.addView(source, new LinearLayout.LayoutParams(-1, -2));
        TextView result = body(card, "Compile to check your draft. Nothing has been uploaded.");
        result.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        Button compile = button("Save draft", false);
        compile.setOnClickListener(v -> {
            try {
                HidScript.Compiled compiled = HidScript.compile(name.getText().toString(), hidTargetByte(), source.getText().toString());
                prefs.edit().putString("hid_name", name.getText().toString())
                        .putInt("hid_target", hidTargetByte())
                        .putString("hid_source", source.getText().toString()).apply();
                result.setText(String.format(Locale.US, "Draft saved · %d / %d program bytes · %d keys · %.2f seconds minimum. Not uploaded.",
                        compiled.programBytes, HidScript.MAX_PROGRAM, compiled.keyCount, compiled.durationMs / 1000.0));
            } catch (IllegalArgumentException error) { result.setText(error.getMessage()); }
        });
        TextWatcher changed = new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int start, int count, int after) { }
            public void onTextChanged(CharSequence s, int start, int before, int count) { result.setText("Draft changed. Compile and save before leaving this page."); }
            public void afterTextChanged(Editable e) { }
        };
        name.addTextChangedListener(changed); source.addTextChangedListener(changed);
        target.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                if (!hidTemplateNames.isEmpty() && position >= 4) { selectHidTemplate(position); return; }
                if (position < 4) hidOsPosition = position;
                // Choosing an OS swaps in that OS's demo script unless the draft was edited by hand.
                String current = source.getText().toString();
                if (hidAutoTemplate == null || current.equals(hidAutoTemplate) || current.equals(HidScript.DEFAULT_SOURCE) || current.isEmpty()) {
                    try { String loaded = HidScript.openUrl(hidUrlEditor.getText().toString(), hidTargetByte()); source.setText(loaded); hidAutoTemplate = loaded; }
                    catch (IllegalArgumentException error) { result.setText(error.getMessage()); return; }
                }
                result.setText("Compile to check and save this target. Nothing has been uploaded.");
            }
            public void onNothingSelected(AdapterView<?> parent) { }
        });
        body(card, "Commands: STRING, DELAY, ENTER, TAB, ESC, navigation keys and modifier chords · 60 seconds maximum");
        sectionLabel(card, "Open-a-URL demo");
        EditText url = hidField("https://example.com/", false);
        hidUrlEditor=url;
        url.setContentDescription("Website URL for the script template");
        url.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        Button template = button("Apply", false);
        hidTemplate=template;
        template.setOnClickListener(v -> {
            try { String loaded = HidScript.openUrl(url.getText().toString(), hidTargetByte()); source.setText(loaded); hidAutoTemplate = loaded; }
            catch (IllegalArgumentException error) { result.setText(error.getMessage()); }
        });
        card.addView(url,new LinearLayout.LayoutParams(-1,dp(50)));
        LinearLayout demoRow=row();
        demoRow.addView(template,new LinearLayout.LayoutParams(0,dp(50),1));
        card.addView(demoRow,new LinearLayout.LayoutParams(-1,-2));
        panels[0].addView(card);
        LinearLayout tplCard = card();
        title(tplCard,"Template library","Saved .txt ducky scripts appear below the OS entries in the target dropdown.");
        LinearLayout tplRow = row();
        Button importScript=button("Import .txt",false);
        importScript.setOnClickListener(v->startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("text/plain").addCategory(Intent.CATEGORY_OPENABLE),IMPORT_HID_TXT));
        Button saveTemplate=button("Save draft as template",false);
        saveTemplate.setOnClickListener(v->{
            EditText field=new EditText(this);
            field.setHint("Template name");
            field.setFilters(new InputFilter[]{new InputFilter.LengthFilter(40)});
            new AlertDialog.Builder(this).setTitle("Template name").setView(field)
                    .setPositiveButton("Save",(dialog,w)->{
                        String templateName=field.getText().toString().trim();
                        if(templateName.isEmpty()||hidSourceEditor.getText().length()==0){toast("Give the template a name with script text.");return;}
                        try{JSONObject store=hidTemplateStore();store.put(templateName,hidSourceEditor.getText().toString());persistHidTemplates(store);toast("Template '"+templateName+"' saved.");}
                        catch(Exception error){toast("Could not save the template.");}
                    })
                    .setNegativeButton("Cancel",null).show();
        });
        Button deleteTemplate=button("Delete selected template",false);
        deleteTemplate.setOnClickListener(v->{
            int position=hidTargetEditor.getSelectedItemPosition();
            if(position<4||position-4>=hidTemplateNames.size()){toast("Pick one of your templates in the target dropdown first.");return;}
            final String templateName=hidTemplateNames.get(position-4);
            new AlertDialog.Builder(this).setTitle("Delete template?").setMessage(templateName)
                    .setPositiveButton("Delete",(dialog,w)->{
                        JSONObject store=hidTemplateStore();
                        store.remove(templateName);
                        persistHidTemplates(store);
                        hidTargetEditor.setSelection(hidOsPosition);
                        toast("Template '"+templateName+"' deleted.");
                    })
                    .setNegativeButton("Cancel",null).show();
        });
        saveTemplate.setText("Save draft");
        deleteTemplate.setText("Delete");
        tplRow.addView(importScript,new LinearLayout.LayoutParams(0,dp(50),1));
        LinearLayout.LayoutParams tplSlot=new LinearLayout.LayoutParams(0,dp(50),1);tplSlot.leftMargin=dp(8);tplRow.addView(saveTemplate,tplSlot);
        LinearLayout.LayoutParams tplSlot2=new LinearLayout.LayoutParams(0,dp(50),1);tplSlot2.leftMargin=dp(8);tplRow.addView(deleteTemplate,tplSlot2);
        tplCard.addView(tplRow,new LinearLayout.LayoutParams(-1,-2));
        panels[0].addView(tplCard);
        LinearLayout sendCard=card();
        title(sendCard,"Send","Upload the script, then choose where the keyboard runs. Owner ownership is checked automatically.");
        hidStatus=body(sendCard,"Connect to check keyboard firmware and ownership.");
        hidStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        hidAccess=body(sendCard,"");
        card.addView(compile,new LinearLayout.LayoutParams(-1,dp(50)));
        hidUpload=button("Upload script",true);
        hidUpload.setOnClickListener(v->{
            if(service==null)return;
            try{
                HidScript.Compiled compiled=HidScript.compile(name.getText().toString(),hidTargetByte(),source.getText().toString());
                prefs.edit().putString("hid_name",name.getText().toString()).putInt("hid_target",hidTargetByte()).putString("hid_source",source.getText().toString()).apply();
                result.setText("Uploading the current editor contents. Watch the ring acknowledgement below.");
                service.uploadHid(compiled);
            }catch(IllegalArgumentException error){result.setText(error.getMessage());}
        });
        sendCard.addView(hidUpload,new LinearLayout.LayoutParams(-1,dp(50)));
        body(sendCard,"Run the uploaded script on:");
        hidPhone=button("This phone",false);
        hidPhone.setOnClickListener(v->{if(service!=null)service.enterHid(HidTransfer.THIS_PHONE);});
        hidHost=button("Another device",false);
        hidHost.setOnClickListener(v->{if(service!=null)service.enterHid(HidTransfer.SEPARATE_HOST);});
        LinearLayout enterActions=row();
        enterActions.addView(hidPhone,new LinearLayout.LayoutParams(0,dp(50),1));
        LinearLayout.LayoutParams hostSlot=new LinearLayout.LayoutParams(0,dp(50),1);hostSlot.leftMargin=dp(8);enterActions.addView(hidHost,hostSlot);
        sendCard.addView(enterActions,new LinearLayout.LayoutParams(-1,-2));
        hidCancel=button("Cancel",false);
        hidCancel.setOnClickListener(v->{if(service!=null)service.cancelHid();});
        hidExit=button("Exit keyboard mode",false);
        hidExit.setOnClickListener(v->{if(service!=null)service.exitHid();});
        LinearLayout stopActions=row();
        stopActions.addView(hidCancel,new LinearLayout.LayoutParams(0,dp(50),1));
        LinearLayout.LayoutParams exitSlot=new LinearLayout.LayoutParams(0,dp(50),1);exitSlot.leftMargin=dp(8);stopActions.addView(hidExit,exitSlot);
        sendCard.addView(stopActions,new LinearLayout.LayoutParams(-1,-2));
        Button advancedToggle=button("Advanced · next-host auto-run",false);
        sendCard.addView(advancedToggle,new LinearLayout.LayoutParams(-1,dp(50)));
        hidAdvanced=column();
        hidAdvanced.setVisibility(View.GONE);
        advancedToggle.setOnClickListener(v->{
            boolean show=hidAdvanced.getVisibility()!=View.VISIBLE;
            hidAdvanced.setVisibility(show?View.VISIBLE:View.GONE);
            advancedToggle.setText(show?"Hide advanced controls":"Advanced · next-host auto-run");
        });
        hidArm=button("Upload & arm for next host",false);
        hidArm.setOnClickListener(v->{
            if(service==null)return;
            try{
                HidScript.Compiled compiled=HidScript.compile(name.getText().toString(),hidTargetByte(),source.getText().toString());
                prefs.edit().putString("hid_name",name.getText().toString()).putInt("hid_target",hidTargetByte()).putString("hid_source",source.getText().toString()).apply();
                result.setText("Uploading this editor and temporary name. Arm is confirmed only after the ring acknowledgement.");
                service.uploadAndArmHid(compiled);refreshHid();
            }catch(IllegalArgumentException error){result.setText(error.getMessage());}
        });
        hidDisarm=button("Disarm next-connection run",false);
        hidDisarm.setOnClickListener(v->{if(service!=null)service.disarmHid();});
        LinearLayout armActions=row();
        armActions.addView(hidArm,new LinearLayout.LayoutParams(0,dp(50),1));
        armActions.addView(hidDisarm,new LinearLayout.LayoutParams(0,dp(50),1));
        hidAdvanced.addView(armActions,new LinearLayout.LayoutParams(-1,-2));
        body(hidAdvanced,"Uploads the visible script and runs it once when the next keyboard host connects. Auto-connect pauses until you return to PWNRing.");
        sendCard.addView(hidAdvanced,new LinearLayout.LayoutParams(-1,-2));
        body(sendCard,"Signals: green = ready/done · red = error/cancel · hold the ring button to leave keyboard mode.");
        panels[0].addView(sendCard);
    }

    private static String hidCoreStatusText(int status){
        switch(status){
            case 0:return "Idle";
            case 1:return "Ready to run";
            case 2:return "Running";
            case 3:return "Done";
            case 4:return "Cancelled";
            case 5:return "Error";
            default:return "Status not confirmed";
        }
    }

    private void refreshHid(){
        if(hidStatus==null)return;
        HidTransfer transfer=service==null?null:service.getHidTransfer();
        boolean available=service!=null && service.isHidAvailable();
        boolean busy=transfer!=null && transfer.isBusy();
        boolean arming=transfer!=null && transfer.isArming();
        boolean known=transfer!=null && transfer.isStatusKnown();
        boolean owner=service!=null && service.canControlHid();
        boolean phoneBonded=service!=null && service.isHidPhoneBonded();
        int flags=transfer==null?0:transfer.getFlags();
        boolean mode=known && (flags&HidTransfer.HID_MODE)!=0;
        boolean armed=known && (flags&HidTransfer.ARMED)!=0;
        boolean armAvailable=service!=null && service.isHidArmAvailable();
        if(hidNameEditor!=null)hidNameEditor.setEnabled(!arming);
        if(hidSourceEditor!=null)hidSourceEditor.setEnabled(!arming);
        if(hidTargetEditor!=null)hidTargetEditor.setEnabled(!arming);
        if(hidTemplate!=null)enabled(hidTemplate,!arming);
        int coreStatus=service==null?-1:service.getHidCoreStatus();
        if(service!=null && service.isHidHandoff())hidStatus.setText("Keyboard handed off. "+service.getLastEvent()+" Auto-connect is paused. A new connection can consume a pending arm; hold the ring button to exit before reconnecting to cancel it.");
        else if(!available)hidStatus.setText(service!=null && service.isReady()?"Keyboard upload requires the matching custom ring firmware.":"Connect to check keyboard firmware and ownership.");
        else if(armed && !busy)hidStatus.setText("Next-connection run armed · "+transfer.getStatus());
        else if(mode && !busy)hidStatus.setText(hidCoreStatusText(coreStatus)+" · "+transfer.getStatus());
        else hidStatus.setText(transfer.getStatus());
        String access=!known?"Status not confirmed":owner?"Confirmed owner phone":transfer.getRole()==2?"Host connection · owner controls unavailable":"Owner approval and encrypted Bluetooth pairing required";
        if(known)access+=" · "+(mode?(armed?"next-connection run pending":hidCoreStatusText(coreStatus)):(flags&HidTransfer.RAM)!=0?"Keyboard storage ready":"Keyboard unavailable · owner recovery still available")+" · "+((flags&HidTransfer.VALID_PROFILE)!=0?"script loaded":"no script");
        if(mode)access+=" · "+((flags&HidTransfer.SUBSCRIBED)!=0?"host input subscribed":"waiting for host input profile");
        if(mode&&phoneBonded&&(flags&HidTransfer.SUBSCRIBED)==0)access+=" · In this phone’s Bluetooth device settings, enable ‘Input device’";
        if(armed)access+=" · one next-connection run pending";
        if(available)access+=" · "+(phoneBonded?"Android paired":"Android not paired");
        if(available&&known&&!owner)access+=" · Restore owner access from the ring card above";
        hidAccess.setText(access);
        enabled(hidUpload,owner&&!busy&&!mode&&(flags&HidTransfer.RAM)!=0);
        enabled(hidArm,armAvailable&&owner&&!busy&&known&&!mode&&(flags&HidTransfer.RAM)!=0&&coreStatus!=2);
        enabled(hidDisarm,armAvailable&&owner&&!busy&&known&&armed);
        boolean enter=owner&&!busy&&known&&!mode&&(flags&(HidTransfer.RAM|HidTransfer.VALID_PROFILE))==(HidTransfer.RAM|HidTransfer.VALID_PROFILE);
        enabled(hidPhone,enter&&phoneBonded);enabled(hidHost,enter);
        enabled(hidCancel,owner);enabled(hidExit,owner&&!busy);
        enabled(hidReboot,service!=null&&service.canRebootRing());
    }

    private EditText hidField(String value, boolean multiline) {
        EditText field = new EditText(this);
        field.setTextColor(TEXT); field.setTextSize(14); field.setGravity(Gravity.TOP);
        field.setTypeface(Typeface.MONOSPACE);
        field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS |
                (multiline ? InputType.TYPE_TEXT_FLAG_MULTI_LINE : 0));
        if (!multiline) field.setSingleLine(true);
        field.setText(value);
        return field;
    }

    private void showKeyboard(EditText field) {
        field.post(()->{
            if(Build.VERSION.SDK_INT>=30 && field.getWindowInsetsController()!=null)
                field.getWindowInsetsController().show(WindowInsets.Type.ime());
            else ((InputMethodManager)getSystemService(INPUT_METHOD_SERVICE)).showSoftInput(field,InputMethodManager.SHOW_IMPLICIT);
        });
    }

    private void selectTab(int selected) {
        for (int i = 0; i < panels.length; i++) {
            panels[i].setVisibility(i == selected ? View.VISIBLE : View.GONE);
            tabs[i].setSelected(i == selected);
            tabs[i].setTextColor(i == selected ? ACCENT : MUTED);
            tabs[i].setBackground(i == selected ? shape(SURFACE_2, SURFACE_2, 10) : shape(0x00000000, 0x00000000, 10));
        }
        if (selected != 1) {
            message.clearFocus();
            ((InputMethodManager) getSystemService(INPUT_METHOD_SERVICE)).hideSoftInputFromWindow(message.getWindowToken(), 0);
        }
        preview.setAccessoryPreview(selected == 1 || service != null && service.isAccessoryFirmware());
    }

    static String batteryDetail(int millivolts, boolean externalPower) {
        String voltage = millivolts >= 0 ? String.format(Locale.getDefault(), "%.2f V", millivolts / 1000.0) : "";
        if (!externalPower) return voltage;
        return voltage.isEmpty() ? "External power" : voltage + " · Power";
    }

    private void refresh() {
        if (status == null) return;
        refreshing = true;
        boolean ready = service != null && service.isReady();
        String currentStatus = service == null ? "Disconnected" : service.getStatus();
        String visibleStatus=currentStatus == null || currentStatus.isEmpty() ? "Disconnected" : currentStatus;
        boolean hidAvailable=ready&&service.isHidAvailable();
        HidTransfer ownerTransfer=hidAvailable?service.getHidTransfer():null;
        boolean ownerKnown=ownerTransfer!=null&&ownerTransfer.isStatusKnown();
        boolean ownerBusy=ownerTransfer!=null&&ownerTransfer.isBusy();
        boolean owner=hidAvailable&&service.canControlHid();
        if(hidAvailable)visibleStatus+=" · "+(owner?"Owner":ownerBusy?"Checking owner…":"Not owner");
        status.setText(visibleStatus);
        status.setTextColor(ready ? ACCENT : TEXT);
        boolean connecting = currentStatus != null && (currentStatus.startsWith("Connecting") || currentStatus.startsWith("Checking") || currentStatus.startsWith("Disconnecting"));
        connect.setText(ready ? "Disconnect" : connecting ? "Connecting…" : "Connect");
        enabled(connect, !connecting);
        int charge = ready ? service.getBattery() : -1;
        int millivolts = ready ? service.getBatteryMillivolts() : -1;
        boolean externalPower = ready && service.getBatteryCharging() == 1;
        battery.setText(charge >= 0 ? charge + "%" : "—%");
        battery.setTextColor(charge >= 0 ? ACCENT : MUTED);
        battery.setContentDescription(charge >= 0
                ? "Ring battery " + charge + " percent" + (Protocol.lowBattery(charge) ? ", charge soon" : "")
                : "Ring battery percentage unavailable");
        String detail = batteryDetail(millivolts, externalPower);
        batteryDetail.setText(detail);
        batteryDetail.setVisibility(detail.isEmpty() ? View.GONE : View.VISIBLE);
        batteryLow.setVisibility(Protocol.lowBattery(charge)?View.VISIBLE:View.GONE);
        autoConnect.setEnabled(service!=null);autoConnect.setChecked(service==null?prefs.getBoolean("auto_connect",true):service.autoConnectEnabled());
        flipDisplay.setChecked(service==null?prefs.getBoolean("display_flip",false):service.displayFlipEnabled());
        boolean paused=autoConnect.isChecked() && service!=null && service.autoConnectPaused();
        connectionHint.setVisibility(paused?View.VISIBLE:View.GONE);
        if(paused)connectionHint.setText("Paused after Disconnect — tap Connect.");
        boolean ownerClaimPending=hidAvailable&&service.isOwnerClaimPending();
        boolean phoneBonded=hidAvailable&&service.isHidPhoneBonded();
        int ownerFlags=ownerTransfer==null?0:ownerTransfer.getFlags();
        boolean ownerReconfirm=phoneBonded&&ownerKnown&&!owner&&(ownerFlags&HidTransfer.OWNER_CLAIMED)!=0;
        ownerAction.setVisibility(hidAvailable&&!owner?View.VISIBLE:View.GONE);
        ownerHint.setVisibility(hidAvailable&&!owner?View.VISIBLE:View.GONE);
        boolean deniedNow=hidAvailable&&!owner&&service!=null&&service.hidStatusText().contains("denied");
        hogpHint.setVisibility(deniedNow?View.VISIBLE:View.GONE);
        openBtSettings.setVisibility(deniedNow?View.VISIBLE:View.GONE);
        ownerAction.setText(ownerClaimPending?"Waiting for ring button…":ownerBusy?"Checking owner access…":ownerReconfirm?"2 · Restore owner access":phoneBonded?"Restore owner access":"2 · Pair & restore owner");
        enabled(ownerAction,hidAvailable&&!owner&&!ownerBusy&&!ownerClaimPending);
        ownerHint.setText(ownerClaimPending?"3 · Hold the ring button for 2 seconds (START on the test ring). Owner status refreshes automatically within 2 seconds.":
                ownerBusy?"Checking pairing and owner status…":!ownerKnown?(service==null?"Connect to check owner access.":service.getLastEvent()):ownerReconfirm?"1 · Hold the ring button for 2 seconds to open recovery. Tap below, then hold once more.":phoneBonded?"Tap once, then hold the ring button for 2 seconds (START on the test ring).":"1 · Hold the ring button for 2 seconds (START on the test ring). Then tap below within 60 seconds.");
        device.setText(service!=null && !service.getDeviceName().isEmpty()?service.getDeviceName():"Ring");
        boolean accessory=service!=null&&service.isAccessoryFirmware();
        preview.setAccessoryPreview(accessory || tabs[1].isSelected());
        preview.setFrame(service == null ? "" : service.getPreview(), ready, service == null ? 0 : service.getFrameCount());
        boolean internalAvailable=accessory&&service.normalControlsAvailable();
        int ledTypeSel=ledTypeSpinner==null?0:ledTypeSpinner.getSelectedItemPosition();
        boolean patternAvailable=ledTypeSel<2||internalLedMode()>0;
        internalLedAvailability.setVisibility(internalAvailable&&patternAvailable?View.GONE:View.VISIBLE);
        internalLedAvailability.setText(!patternAvailable?"This firmware does not support this pattern.":
                !ready?"Connect a ring.":accessory?"Restore owner access in the ring card above.":"Current firmware has no Bluetooth light control.");
        enabled(internalStart,internalAvailable&&patternAvailable);
        enabled(internalStop,internalAvailable);
        String displayLabel=accessory?"DISPLAY PREVIEW":"LIVE DISPLAY";
        displayMode.setText(preview.hasLocalTextPreview() ? "PHONE PREVIEW" : !ready ? "PLACE RING TO PREVIEW" : service.isPaused() ? "SCROLL PAUSED" : service.isScrolling() ? displayLabel+" · SCROLLING" : displayLabel);
        boolean normal=service!=null && service.normalControlsAvailable();
        textAvailability.setVisibility(normal?View.GONE:View.VISIBLE);
        textAvailability.setText(!ready?"Connect a ring to send text.":accessory&&service.isHidAvailable()?"Restore owner access in the ring card above.":accessory?"Restore owner access in the ring card above.":"Text sending is unavailable on this connection.");
        show.setText(normal ? "Show first 5" : "Preview first 5");
        scroll.setText(normal ? "Scroll message" : "Preview scroll");
        enabled(show, true);
        enabled(scroll, true);
        enabled(stop, normal || preview.hasLocalTextPreview());
        enabled(savePreset, service != null);
        speed.setEnabled(service != null);
        for (Button button : speedButtons) enabled(button, service != null);
        if (!speed.isPressed()) speed.setProgress(service == null ? prefs.getInt("pause", 100) : service.getPauseMs());
        updateSpeedLabel(speed.getProgress());
        String event = service == null ? "" : service.getLastEvent();
        feedback.setText(event == null ? "" : event);
        feedback.setVisibility(event == null || event.isEmpty() ? View.GONE : View.VISIBLE);
        boolean buttonControls = ready && service.hasButtonControls();
        boolean exclusive=ready && service.hasExclusiveButtonControls();
        boolean locked=service!=null && service.buttonLocked();
        buttonLock.setEnabled(service!=null);
        buttonLock.setChecked(locked);
        buttonAvailability.setText(!ready ? "Shortcuts are saved on this phone." : exclusive ? !service.isButtonModeApplied() ? "Applying button mode…" : locked ? "Ring button locked." : "Ring button active." : buttonControls ? "Ring button active." : "Current firmware has no Bluetooth button control.");
        for (int i = 0; i < buttonActions.length; i++) {
            buttonActions[i].setEnabled(service!=null);
            String action = service == null ? prefs.getString("button_"+BUTTON_PRESSES[i],i==0?"speed":i==1?"pause":"preset") : service.getButtonAction(BUTTON_PRESSES[i]);
            int selection = ACTIONS.length - 1;
            for (int j = 0; j < ACTIONS.length; j++) if (ACTIONS[j].equals(action)) selection = j;
            buttonActions[i].setSelection(selection);
        }
        String last = service == null ? "" : service.getLastButton();
        lastButton.setText(last == null || last.isEmpty() ? "No button press yet." : "Last button press · " + last);
        String legacyPreset=prefs.getString("preset", "1337");
        presetLabel.setText("hello".equalsIgnoreCase(legacyPreset)||"HELLO FROM YOUR RING".equalsIgnoreCase(legacyPreset)?"1337":legacyPreset);
        boolean ledControls = ready && service.hasLedControls();
        ledAvailability.setVisibility(ledControls?View.GONE:View.VISIBLE);
        ledAvailability.setText(!ready ? "Connect a ring." : "Outer indicators are unavailable on this connection.");
        ledsOnly.setEnabled(service!=null);
        ledsOnly.setChecked(service!=null&&service.ledOnly());
        enabled(ledsOff, ledControls);
        notificationLeds.setEnabled(service!=null);
        notificationLeds.setChecked(service==null || service.notificationLedsEnabled());
        notificationLedStatus.setText(!ready?"Connect a ring.":!ledControls?"Notification lights are unavailable on this connection.":service.isNotificationBlinking()?"Blinking · "+(service.getUnreadMessages()>0?"messages ":"")+(service.getRedAlerts()>0?"Protect+ / missed call":""):service.notificationLedsEnabled()&&service.notificationLightsExpired()?"Lights stopped after five minutes. A new alert can restart them.":"No matching alerts, or notification lights are paused.");
        notifications.setEnabled(service != null);
        notifications.setChecked(service != null && service.notificationsEnabled());
        boolean allowed = notificationAccess();
        boolean forwarding = service != null && service.notificationsEnabled();
        accessLabel.setText(!allowed ? "Android notification access is required." : !forwarding ? "Access granted. Forwarding is off." : !ready ? "Access granted. Connect your ring to start forwarding." : "Access granted. New notifications will appear on your ring.");
        accessLabel.setTextColor(allowed ? ACCENT : MUTED);
        access.setText(allowed ? "Manage notification access" : "Allow notification access");
        refreshHid();
        refreshing = false;
    }

    private void connectRequested() {
        if (service == null) {
            status.setText("Starting connection service…");
            return;
        }
        ArrayList<String> missing = new ArrayList<>();
        if (Build.VERSION.SDK_INT >= 31 && checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED) missing.add(Manifest.permission.BLUETOOTH_CONNECT);
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED && !prefs.getBoolean("notification_permission_asked", false)) missing.add(Manifest.permission.POST_NOTIFICATIONS);
        if (!missing.isEmpty()) {
            prefs.edit().putBoolean("notification_permission_asked", true).apply();
            requestPermissions(missing.toArray(new String[0]), PERMISSIONS);
            return;
        }
        BluetoothManager manager = (BluetoothManager) getSystemService(BLUETOOTH_SERVICE);
        BluetoothAdapter adapter = manager == null ? null : manager.getAdapter();
        if (adapter == null) {
            pendingConnect = false;
            toast("This phone does not support Bluetooth.");
            return;
        }
        try {
            if (!adapter.isEnabled()) {
                startActivityForResult(new Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE), ENABLE_BT);
                return;
            }
            pendingConnect = false;
            service.connect();
        } catch (SecurityException e) {
            pendingConnect = false;
            toast("Allow Nearby devices access to connect your ring.");
        } catch (android.content.ActivityNotFoundException e) {
            pendingConnect = false;
            toast("Turn Bluetooth on in Android settings, then connect again.");
        }
    }

    @Override public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        if (request != PERMISSIONS || !pendingConnect) return;
        if (Build.VERSION.SDK_INT >= 31 && checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED) {
            pendingConnect = false;
            toast("Nearby devices permission is needed to connect your ring.");
            return;
        }
        connectRequested();
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == ENABLE_BT) {
            if (result == RESULT_OK) connectRequested();
            else { pendingConnect = false; toast("Bluetooth must be on to connect your ring."); }
        }
        if (request == IMPORT_HID_TXT && result == RESULT_OK && data != null && data.getData() != null) importHidScript(data.getData());
    }

    private int hidTargetByte() {
        int position = hidTargetEditor == null ? hidOsPosition : hidTargetEditor.getSelectedItemPosition();
        return (position < 4 ? position : hidOsPosition) + 1;
    }

    private JSONObject hidTemplateStore() {
        try { return new JSONObject(prefs.getString("hid_templates", "{}")); } catch (Exception error) { return new JSONObject(); }
    }

    private void persistHidTemplates(JSONObject store) {
        prefs.edit().putString("hid_templates", store.toString()).apply();
        reloadHidTemplates();
    }

    private void reloadHidTemplates() {
        hidTemplateNames.clear();
        try {
            JSONObject store = hidTemplateStore();
            java.util.Iterator<String> keys = store.keys();
            while (keys.hasNext()) { String name = keys.next(); if (store.optString(name).length() > 0) hidTemplateNames.add(name); }
        } catch (Exception ignored) { }
        java.util.Collections.sort(hidTemplateNames);
        while (hidSpinnerItems.size() > 4) hidSpinnerItems.remove(hidSpinnerItems.size() - 1);
        hidSpinnerItems.addAll(hidTemplateNames);
        if (hidTemplateAdapter != null) hidTemplateAdapter.notifyDataSetChanged();
    }

    private void selectHidTemplate(int position) {
        if (hidSourceEditor == null || position - 4 >= hidTemplateNames.size()) return;
        String script = hidTemplateStore().optString(hidTemplateNames.get(position - 4), null);
        if (script == null) return;
        hidSourceEditor.setText(script);
        hidAutoTemplate = script;
    }

    private void importHidScript(android.net.Uri uri) {
        String base = "imported";
        try (android.database.Cursor cursor = getContentResolver().query(uri, new String[]{android.provider.OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) base = cursor.getString(0);
        } catch (Exception ignored) { }
        try (java.io.BufferedReader reader = new java.io.BufferedReader(new java.io.InputStreamReader(getContentResolver().openInputStream(uri)))) {
            StringBuilder script = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) { if (script.length() > HidScript.MAX_SOURCE) break; script.append(line).append('\n'); }
            String text = script.toString();
            if (text.trim().isEmpty()) { toast("That file contains no script text."); return; }
            if (text.length() > HidScript.MAX_SOURCE) text = text.substring(0, HidScript.MAX_SOURCE);
            base = base.replaceAll("[^A-Za-z0-9 _-]", "").trim();
            String name = base.isEmpty() ? "imported" : base;
            int suffix = 0;
            String stem = base.isEmpty() ? "imported" : base.substring(0, Math.min(30, base.length()));
            name = stem;
            while (hidTemplateStore().has(name)) { ++suffix; name = stem + "_" + suffix; }
            JSONObject store = hidTemplateStore();
            store.put(name, text);
            persistHidTemplates(store);
            if (hidSourceEditor != null) { hidSourceEditor.setText(text); hidAutoTemplate = text; }
            toast("Template '" + name + "' imported. Compile and save the draft, then upload.");
        } catch (Exception error) { toast("Could not read that file."); }
    }

    private boolean notificationAccess() {
        ComponentName component = new ComponentName(this, NotificationBridge.class);
        if (Build.VERSION.SDK_INT >= 27) return ((NotificationManager) getSystemService(NOTIFICATION_SERVICE)).isNotificationListenerAccessGranted(component);
        String enabled = Settings.Secure.getString(getContentResolver(), "enabled_notification_listeners");
        if (enabled != null) for (String entry : enabled.split(":")) if (component.equals(ComponentName.unflattenFromString(entry))) return true;
        return false;
    }

    private void sendMessage(boolean scrolling) {
        String value = validMessage();
        if (value == null) return;
        if (service != null && service.normalControlsAvailable()) {
            preview.clearTextPreview();
            service.sendText(value, scrolling);
        } else {
            preview.playTextPreview(value, scrolling, service == null ? prefs.getInt("pause", 100) : service.getPauseMs());
            refresh();
        }
        message.clearFocus();
        ((InputMethodManager) getSystemService(INPUT_METHOD_SERVICE)).hideSoftInputFromWindow(message.getWindowToken(), 0);
        preview.post(() -> preview.requestRectangleOnScreen(new android.graphics.Rect(0, 0, preview.getWidth(), preview.getHeight())));
    }

    private String validMessage() {
        String value = message.getText().toString();
        if (value.trim().isEmpty()) { toast("Enter a message first."); return null; }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 32 || c > 126) { toast("Use English letters, numbers and standard symbols."); return null; }
        }
        return value;
    }

    private void updateSpeedLabel(int pause) {
        speedLabel.setText(pause == 0 ? "Fastest · no pause" : String.format(Locale.US, "%.2f s pause", pause / 1000f));
        if (Build.VERSION.SDK_INT >= 30) speed.setStateDescription(pause == 0 ? "Fastest" : pause + " milliseconds");
    }

    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        return layout;
    }
    private LinearLayout row() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.HORIZONTAL);
        layout.setGravity(Gravity.CENTER_VERTICAL);
        return layout;
    }
    private LinearLayout card() {
        LinearLayout layout = column();
        layout.setPadding(dp(16), dp(16), dp(16), dp(16));
        layout.setBackground(shape(SURFACE, HAIRLINE, 16));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = dp(10);
        layout.setLayoutParams(lp);
        return layout;
    }
    private TextView text(String value, float size, int color) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setFontFeatureSettings("tnum");
        view.setLineSpacing(dp(3), 1);
        return view;
    }
    private void title(LinearLayout parent, String title, String description) {
        TextView heading = text(title, 17, TEXT);
        heading.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        if (Build.VERSION.SDK_INT >= 28) heading.setAccessibilityHeading(true);
        parent.addView(heading);
        if (description == null) return;
        TextView subtitle = body(parent, description);
        subtitle.setTextSize(12);
        subtitle.setPadding(0, dp(4), 0, dp(12));
    }
    private void sectionLabel(LinearLayout parent, String value) {
        TextView label = text(value, 11, ACCENT);
        label.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        label.setAllCaps(true);
        label.setLetterSpacing(.08f);
        label.setPadding(0, dp(12), 0, 0);
        parent.addView(label);
        if (Build.VERSION.SDK_INT >= 28) label.setAccessibilityHeading(true);
    }
    private TextView body(LinearLayout parent, String value) {
        TextView view = text(value, 12, MUTED);
        view.setPadding(0, dp(8), 0, 0);
        parent.addView(view);
        return view;
    }
    private Button button(String label, boolean primary) {
        Button button = new Button(this);
        button.setText(label);
        button.setTextSize(13);
        button.setTextColor(primary ? BG : TEXT);
        button.setAllCaps(false);
        button.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        button.setLetterSpacing(.01f);
        button.setMinWidth(0);
        button.setMinimumWidth(0);
        button.setMinHeight(dp(48));
        button.setMinimumHeight(dp(48));
        button.setPadding(dp(10), 0, dp(10), 0);
        button.setStateListAnimator(null);
        button.setElevation(0);
        button.setBackground(new RippleDrawable(ColorStateList.valueOf(0x44ff1744), shape(primary ? ACCENT : BG, primary ? ACCENT : HAIRLINE, 12), null));
        return button;
    }
    private GradientDrawable shape(int fill, int stroke, int radius) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(fill);
        drawable.setCornerRadius(dp(radius));
        drawable.setStroke(dp(1), stroke);
        return drawable;
    }
    private void addPair(LinearLayout row, View left, View right) {
        row.addView(left, new LinearLayout.LayoutParams(0, dp(46), 1));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(46), 1);
        lp.leftMargin = dp(8);
        row.addView(right, lp);
    }
    private void enabled(View view, boolean enabled) { view.setEnabled(enabled); view.setAlpha(enabled ? 1 : .42f); }
    private int dp(float value) { return Math.round(value * getResources().getDisplayMetrics().density); }
    private void toast(String value) { Toast.makeText(this, value, Toast.LENGTH_LONG).show(); }
}
