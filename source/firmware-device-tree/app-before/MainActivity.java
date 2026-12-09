package com.bako.ringlab;

import android.Manifest;
import android.app.Activity;
import android.app.Dialog;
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
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.InputDevice;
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
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.SeekBar;
import android.widget.Spinner;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;
import java.util.ArrayList;
import java.util.Locale;

public final class MainActivity extends Activity {
    private static final int BG = 0xff080e18, CARD = 0xff101c2a, BORDER = 0xff223647;
    private static final int TEXT = 0xffedf6fb, MUTED = 0xffa2b5c7, ACCENT = 0xff65f4df;
    private static final int PERMISSIONS = 41, ENABLE_BT = 42;
    private static final String[] GESTURES = {"single", "double", "hold"};
    private static final String[] ACTIONS = {"speed", "pause", "next", "gesture", "preset", "battery", "clock", "notification", "red", "green", "none"};
    private static final String[] ACTION_LABELS = {"Cycle scroll speed", "Play / pause media", "Next track", "Toggle gestures", "Show saved message", "Show battery", "Show time", "Show last notification", "Blink red indicator", "Blink green indicator", "Do nothing"};
    private static final int[] TAP_MODES = {0, 1, 2, 4};
    private RingService service;
    private SharedPreferences prefs;
    private boolean bound, pendingConnect, refreshing;
    private LinearLayout root;
    private RingPreview preview;
    private TextView status, battery, device, displayMode, feedback, count, speedLabel;
    private TextView presetLabel, buttonAvailability, lastButton, ledAvailability, accessLabel, connectionHint, batteryLow, notificationLedStatus;
    private EditText message;
    private SeekBar speed;
    private Switch notifications, appNamesOnly, ledsOnly, buttonLock, autoConnect, notificationLeds;
    private Button connect, show, scroll, stop, savePreset, red, green, ledsOff, access;
    private Spinner tapMode;
    private SeekBar tapThreshold;
    private TextView tapThresholdLabel, tapStatus, laptopHelp, tapGuide;
    private Button tapApply, tapRefresh, tapTest, laptopHandoff;
    private TextView hidStatus, hidAccess;
    private Button hidPair, hidRefresh, hidClaim, hidUpload, hidPhone, hidHost, hidCancel, hidExit;
    private boolean tapDirty;
    private int tapShownMode;
    private Dialog tapTestDialog;
    private final Spinner[] gestures = new Spinner[3];
    private final Button[] tabs = new Button[6];
    private final LinearLayout[] panels = new LinearLayout[6];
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
        refresh();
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
        if (tapTestDialog != null) tapTestDialog.dismiss();
        if (service != null) service.setListener(null);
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
        TextView wordmark = text("ORBIT", 26, TEXT);
        wordmark.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        wordmark.setLetterSpacing(.18f);
        brand.addView(wordmark);
        TextView subtitle = text("YOUR RING. YOUR SIGNAL.", 9, MUTED);
        subtitle.setLetterSpacing(.13f);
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
        header.addView(connect, new LinearLayout.LayoutParams(dp(116), dp(48)));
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
        device = text(Protocol.NAME, 11, MUTED);
        device.setLetterSpacing(.12f);
        deviceInfo.addView(device);
        status = text("Disconnected", 16, TEXT);
        status.setPadding(0, dp(5), dp(8), 0);
        deviceInfo.addView(status);
        deviceRow.addView(deviceInfo, new LinearLayout.LayoutParams(0, -2, 1));
        battery = text("—", 18, ACCENT);
        battery.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        battery.setContentDescription("Battery unavailable");
        deviceRow.addView(battery);
        deviceCard.addView(deviceRow);
        autoConnect=new Switch(this);
        autoConnect.setText("Auto-connect");autoConnect.setTextColor(TEXT);autoConnect.setTextSize(14);autoConnect.setMinHeight(dp(48));
        autoConnect.setOnCheckedChangeListener((button,checked)->{
            if(!refreshing && service!=null){service.setAutoConnectEnabled(checked);if(checked && !service.isReady()){pendingConnect=true;connectRequested();}}
        });
        deviceCard.addView(autoConnect,new LinearLayout.LayoutParams(-1,-2));
        connectionHint=body(deviceCard,"Reconnect automatically when your ring is available.");
        batteryLow=body(deviceCard,"Ring battery low. Charge your ring soon.");batteryLow.setTextColor(0xffffae8e);
        content.addView(deviceCard);

        preview = new RingPreview(this);
        content.addView(preview, new LinearLayout.LayoutParams(-1, dp(210)));
        displayMode = text("CONNECT TO SEE YOUR DISPLAY", 10, MUTED);
        displayMode.setLetterSpacing(.13f);
        displayMode.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams modeParams = new LinearLayout.LayoutParams(-1, dp(28));
        modeParams.bottomMargin = dp(12);
        content.addView(displayMode, modeParams);

        LinearLayout tabRow = row();
        tabRow.setPadding(dp(4), dp(4), dp(4), dp(4));
        tabRow.setBackground(shape(0xff0e1825, BORDER, 16));
        String[] labels = {"Text", "Button", "LEDs", "Notifications", "Gestures", "HID Scripts"};
        for (int i = 0; i < tabs.length; i++) {
            final int index = i;
            tabs[i] = button(labels[i], false);
            tabs[i].setMaxLines(2);
            tabs[i].setAutoSizeTextTypeUniformWithConfiguration(9, 12, 1, android.util.TypedValue.COMPLEX_UNIT_SP);
            tabs[i].setPadding(dp(2), 0, dp(2), 0);
            tabs[i].setOnClickListener(v -> selectTab(index));
            tabRow.addView(tabs[i], new LinearLayout.LayoutParams(dp(100), dp(48)));
        }
        LinearLayout.LayoutParams tabParams = new LinearLayout.LayoutParams(-1, -2);
        tabParams.bottomMargin = dp(14);
        HorizontalScrollView tabScroll = new HorizontalScrollView(this);
        tabScroll.setHorizontalScrollBarEnabled(false);
        tabScroll.addView(tabRow);
        content.addView(tabScroll, tabParams);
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
        buildGestures();
        buildHidScripts();
        feedback = text("", 12, MUTED);
        feedback.setPadding(dp(4), dp(2), dp(4), dp(16));
        feedback.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        content.addView(feedback);
        selectTab(0);
    }

    private void buildText() {
        LinearLayout composer = card();
        title(composer, "Send a little signal", "Five characters at once. A whole message in motion.");
        message = new EditText(this);
        message.setTextColor(TEXT);
        message.setHintTextColor(MUTED);
        message.setHint("HELLO FROM YOUR RING");
        message.setTextSize(18);
        message.setTypeface(Typeface.MONOSPACE);
        message.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        message.setFilters(new InputFilter[]{new InputFilter.LengthFilter(80)});
        message.setMinLines(2);
        message.setMaxLines(3);
        message.setGravity(Gravity.TOP | Gravity.START);
        message.setPadding(dp(14), dp(14), dp(14), dp(14));
        message.setBackground(shape(0xff09121e, BORDER, 12));
        message.setContentDescription("Message, up to 80 characters");
        composer.addView(message, new LinearLayout.LayoutParams(-1, -2));
        count = text("", 11, MUTED);
        count.setGravity(Gravity.END);
        count.setPadding(0, dp(7), 0, dp(10));
        composer.addView(count);
        message.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int before, int after) { }
            @Override public void onTextChanged(CharSequence s, int start, int before, int after) {
                count.setText(s.length() + " / 80 · English letters, numbers & symbols");
                prefs.edit().putString("draft", s.toString()).apply();
            }
            @Override public void afterTextChanged(Editable value) { }
        });
        message.setText(prefs.getString("draft", "HELLO"));
        LinearLayout sendRow = row();
        show = button("Show first 5", false);
        scroll = button("Scroll message", true);
        show.setOnClickListener(v -> sendMessage(false));
        scroll.setOnClickListener(v -> sendMessage(true));
        addPair(sendRow, show, scroll);
        composer.addView(sendRow);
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
        stop.setOnClickListener(v -> { if (service != null) service.stopText(); });
        addPair(secondary, savePreset, stop);
        LinearLayout.LayoutParams secondaryParams = new LinearLayout.LayoutParams(-1, -2);
        secondaryParams.topMargin = dp(8);
        composer.addView(secondary, secondaryParams);
        panels[0].addView(composer);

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
        panels[0].addView(speedCard);
    }

    private void buildButton() {
        LinearLayout card = card();
        title(card, "One button. Your shortcuts.", "Choose what happens when you touch the ring.");
        buttonAvailability = body(card, "Connect your ring to configure its button.");
        buttonLock=new Switch(this);
        buttonLock.setText("Lock ring button");
        buttonLock.setTextColor(TEXT);
        buttonLock.setTextSize(15);
        buttonLock.setMinHeight(dp(56));
        buttonLock.setOnCheckedChangeListener((button,checked)->{if(!refreshing&&service!=null)service.setButtonLocked(checked);});
        card.addView(buttonLock,new LinearLayout.LayoutParams(-1,-2));
        body(card,"Ignore button presses while ORBIT controls the ring. Your text and lights keep working.");
        String[] gestureLabels = {"Single tap", "Double tap", "Press & hold"};
        for (int i = 0; i < gestures.length; i++) {
            final int index = i;
            TextView label = text(gestureLabels[i], 13, MUTED);
            label.setPadding(0, dp(14), 0, dp(4));
            card.addView(label);
            Spinner spinner = new Spinner(this);
            ArrayAdapter<String> adapter = new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item, ACTION_LABELS);
            spinner.setAdapter(adapter);
            spinner.setBackground(shape(0xff09121e, BORDER, 10));
            spinner.setPadding(dp(8), 0, dp(8), 0);
            spinner.setContentDescription(gestureLabels[i] + " action");
            spinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
                @Override public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                    if (!refreshing && service != null && service.hasButtonControls() && !ACTIONS[position].equals(service.getButtonAction(GESTURES[index]))) {
                        if ((ACTIONS[position].equals("red") || ACTIONS[position].equals("green")) && !service.hasLedControls()) {
                            toast("External LED control is not available on this ring yet.");
                            refresh();
                            return;
                        }
                        service.setButtonAction(GESTURES[index], ACTIONS[position]);
                    }
                }
                @Override public void onNothingSelected(AdapterView<?> parent) { }
            });
            gestures[i] = spinner;
            card.addView(spinner, new LinearLayout.LayoutParams(-1, dp(52)));
        }
        body(card, "Show last notification: red shows CALL MISS or PROTECT++; green shows the messaging app name. Red takes priority when both are pending. Works with forwarding off.");
        lastButton = body(card, "No button press yet.");
        lastButton.setPadding(0, dp(16), 0, 0);
        panels[1].addView(card);
        LinearLayout saved = card();
        title(saved, "Your saved message", "Choose “Show saved message” above to put it on your ring.");
        presetLabel = text("", 16, ACCENT);
        saved.addView(presetLabel);
        body(saved, "Edit and save your message in the Text tab.");
        panels[1].addView(saved);
    }

    private void buildLeds() {
        LinearLayout card = card();
        title(card, "A flash of color", "Control the two outer indicators: red and green.");
        ledAvailability = body(card, "Connect your ring to check LED availability.");
        ledsOnly=new Switch(this);
        ledsOnly.setText("LEDs only");
        ledsOnly.setTextColor(TEXT);
        ledsOnly.setTextSize(15);
        ledsOnly.setMinHeight(dp(56));
        ledsOnly.setOnCheckedChangeListener((button,checked)->{if(!refreshing&&service!=null)service.setLedOnly(checked);});
        card.addView(ledsOnly,new LinearLayout.LayoutParams(-1,-2));
        body(card,"Keep the digits dark during manual blink tests. Scrolling resumes afterward.");
        LinearLayout flashes = row();
        red = button("Blink red", false);
        red.setTextColor(0xffff9d9d);
        green = button("Blink green", false);
        green.setTextColor(0xff99e9b6);
        red.setOnClickListener(v -> { if (service != null) service.blinkLed("red", 1, 3); });
        green.setOnClickListener(v -> { if (service != null) service.blinkLed("green", 1, 3); });
        addPair(flashes, red, green);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.topMargin = dp(18);
        card.addView(flashes, lp);
        ledsOff = button("Outer indicators off", false);
        ledsOff.setOnClickListener(v -> { if (service != null) service.ledsOff(); });
        LinearLayout.LayoutParams offParams = new LinearLayout.LayoutParams(-1, dp(48));
        offParams.topMargin = dp(8);
        card.addView(ledsOff, offParams);
        body(card, "Three blinks per press. Indicators off also pauses notification lights; re-enable them in Notifications. The inner sensing lights stay under the ring’s control.");
        panels[2].addView(card);
    }

    private void buildNotifications() {
        LinearLayout lights=card();
        title(lights,"Notification lights","One blink per second. Both colors alternate when needed.");
        notificationLeds=new Switch(this);notificationLeds.setText("Notification LEDs");notificationLeds.setTextColor(TEXT);notificationLeds.setTextSize(15);notificationLeds.setMinHeight(dp(56));
        notificationLeds.setOnCheckedChangeListener((button,checked)->{if(!refreshing && service!=null)service.setNotificationLedsEnabled(checked);});
        lights.addView(notificationLeds,new LinearLayout.LayoutParams(-1,-2));
        body(lights,"Green: message notifications. Red: Protect+ alerts or missed calls. Protect+ monitoring status is ignored.");
        body(lights,"Stops after five minutes, or sooner when alerts are cleared. A new alert can start a new five-minute window. Text forwarding can stay off. Digits stay dark when no text is active.");
        notificationLedStatus=body(lights,"");panels[3].addView(lights);
        LinearLayout card = card();
        title(card, "Keep the important things close", "New notifications scroll across your ring.");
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
        appNamesOnly=new Switch(this);
        appNamesOnly.setText("App name only");
        appNamesOnly.setTextColor(TEXT);
        appNamesOnly.setTextSize(15);
        appNamesOnly.setMinHeight(dp(56));
        appNamesOnly.setPadding(0,dp(8),0,dp(8));
        appNamesOnly.setOnCheckedChangeListener((button,checked)->{if(!refreshing&&service!=null)service.setNotificationAppOnly(checked);});
        card.addView(appNamesOnly,new LinearLayout.LayoutParams(-1,-2));
        body(card,"Show which app sent it, without its title or message.");
        accessLabel = body(card, "Notification access is not enabled.");
        access = button("Allow notification access", true);
        access.setOnClickListener(v -> {
            try { startActivity(new Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)); }
            catch (android.content.ActivityNotFoundException e) { toast("Notification access settings are unavailable on this phone."); }
        });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, dp(50));
        lp.topMargin = dp(16);
        card.addView(access, lp);
        body(card, "Allow ORBIT Ring in Android settings, then switch forwarding on. Notification text is sent to your ring over Bluetooth.");
        panels[3].addView(card);
    }

    private void buildGestures() {
        LinearLayout card = card();
        title(card, "A tap beyond your ring", "Tap the finger wearing your ring to control music, videos or a reader.");
        tapMode = new Spinner(this);
        tapMode.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item,
                new String[]{"Off", "Music", "Video", "Reader"}));
        tapMode.setBackground(shape(0xff09121e, BORDER, 10));
        tapMode.setPadding(dp(8), 0, dp(8), 0);
        tapMode.setContentDescription("Gesture mode");
        tapMode.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                int mode = TAP_MODES[position];
                boolean edited = !refreshing && tapMode.isEnabled() && mode != tapShownMode;
                tapShownMode = mode;
                if (edited) { tapDirty = true; refreshGestures(); }
            }
            @Override public void onNothingSelected(AdapterView<?> parent) { }
        });
        card.addView(tapMode, new LinearLayout.LayoutParams(-1, dp(52)));
        tapThresholdLabel = body(card, "Tap threshold · 1 / 10");
        tapThreshold = new SeekBar(this);
        tapThreshold.setMax(9);
        tapThreshold.setProgressTintList(ColorStateList.valueOf(ACCENT));
        tapThreshold.setThumbTintList(ColorStateList.valueOf(ACCENT));
        tapThreshold.setContentDescription("Tap threshold, one to ten");
        tapThreshold.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
            @Override public void onProgressChanged(SeekBar bar, int progress, boolean fromUser) {
                tapThresholdLabel.setText("Tap threshold · " + (progress + 1) + " / 10");
                if (fromUser) { tapDirty = true; refreshGestures(); }
            }
            @Override public void onStartTrackingTouch(SeekBar bar) { }
            @Override public void onStopTrackingTouch(SeekBar bar) { }
        });
        card.addView(tapThreshold, new LinearLayout.LayoutParams(-1, dp(48)));
        LinearLayout actions = row();
        tapApply = button("Apply", true);
        tapApply.setOnClickListener(v -> {
            if (service != null && service.isTapReady() && service.supportsTapGestures() && !service.isTapBusy()) {
                tapDirty = false;
                service.applyTapMode(TAP_MODES[tapMode.getSelectedItemPosition()], tapThreshold.getProgress() + 1);
            }
        });
        tapRefresh = button("Refresh", false);
        tapRefresh.setOnClickListener(v -> {
            if (service != null && service.isReady() && !service.isTapBusy()) {
                tapDirty = false;
                service.refreshTapInfo();
                refresh();
            }
        });
        addPair(actions, tapApply, tapRefresh);
        card.addView(actions);
        tapStatus = body(card, "Connect to check gestures.");
        tapStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        tapGuide=body(card,"");
        body(card,"Assign Toggle gestures in Button to enter this mode with a button shortcut. Reader mode also needs page-turn support in your reading app.");
        body(card, "Unlock the ring button before enabling gestures. Reader apps may need volume-key page turning enabled.");
        tapTest = button("Test on phone", false);
        tapTest.setOnClickListener(v -> showTapTest());
        LinearLayout.LayoutParams testParams = new LinearLayout.LayoutParams(-1, dp(50));
        testParams.topMargin = dp(16);
        card.addView(tapTest, testParams);
        body(card, "Use Video mode for this numbered-list test. A configured mode alone does not confirm movement.");
        body(card, "Gestures use more power. Off restores the sensor rate saved before activation.");
        panels[4].addView(card);
        LinearLayout laptop = card();
        title(laptop, "Take it to your laptop", "Hand control from this phone to a paired laptop.");
        laptopHandoff = button("Use with laptop", false);
        laptopHandoff.setOnClickListener(v -> {
            if(service!=null&&service.canHandoffToLaptop()){
                service.handoffToLaptop();
                try{startActivity(new Intent(Settings.ACTION_BLUETOOTH_SETTINGS));}
                catch(android.content.ActivityNotFoundException error){toast("Open Bluetooth settings to disconnect the ring from this phone.");}
            }
        });
        laptop.addView(laptopHandoff, new LinearLayout.LayoutParams(-1, dp(50)));
        laptopHelp = body(laptop, "Video mode and the standalone ring update are required.");
        panels[4].addView(laptop);
    }

    private void buildHidScripts() {
        LinearLayout card = card();
        title(card, "HID script profile", "Prepare on your phone. Run with the ring button.");
        body(card, "Compile and upload a profile, then choose where to use the ring keyboard. A button press starts the uploaded script only after the host is authorized.");
        body(card, "Temporary Bluetooth name");
        EditText name = hidField(prefs.getString("hid_name", "ORBIT_KEYS"), false);
        name.setContentDescription("Temporary Bluetooth pairing name");
        name.setFilters(new InputFilter[]{new InputFilter.LengthFilter(HidScript.MAX_NAME)});
        card.addView(name);
        body(card, "Used only in HID mode. Exit restores ORBIT_1337; host Bluetooth settings may keep a cached name.");
        body(card, "Target device");
        Spinner target = new Spinner(this);
        target.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_spinner_dropdown_item,
                new String[]{"Android", "Linux", "Windows 10 / 11"}));
        target.setSelection(Math.max(0, Math.min(2, prefs.getInt("hid_target", HidScript.LINUX) - 1)));
        target.setContentDescription("HID script target operating system");
        card.addView(target, new LinearLayout.LayoutParams(-1, dp(52)));
        body(card, "Keyboard layout: US English. Set the host to this layout. Other layouts are not supported yet.");
        EditText source = hidField(prefs.getString("hid_source", HidScript.DEFAULT_SOURCE), true);
        source.setContentDescription("DuckyScript subset editor");
        source.setFilters(new InputFilter[]{new InputFilter.LengthFilter(HidScript.MAX_SOURCE)});
        source.setMinLines(5);
        card.addView(source, new LinearLayout.LayoutParams(-1, -2));
        TextView result = body(card, "Compile to check your draft. Nothing has been uploaded.");
        result.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        Button compile = button("Compile & save draft", true);
        compile.setOnClickListener(v -> {
            try {
                HidScript.Compiled compiled = HidScript.compile(name.getText().toString(), target.getSelectedItemPosition() + 1, source.getText().toString());
                prefs.edit().putString("hid_name", name.getText().toString())
                        .putInt("hid_target", target.getSelectedItemPosition() + 1)
                        .putString("hid_source", source.getText().toString()).apply();
                result.setText(String.format(Locale.US, "Draft saved · %d / %d program bytes · %d keys · %.2f seconds minimum. Not uploaded.",
                        compiled.programBytes, HidScript.MAX_PROGRAM, compiled.keyCount, compiled.durationMs / 1000.0));
            } catch (IllegalArgumentException error) { result.setText(error.getMessage()); }
        });
        card.addView(compile, new LinearLayout.LayoutParams(-1, dp(50)));
        TextWatcher changed = new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int start, int count, int after) { }
            public void onTextChanged(CharSequence s, int start, int before, int count) { result.setText("Draft changed. Compile and save before leaving this page."); }
            public void afterTextChanged(Editable e) { }
        };
        name.addTextChangedListener(changed); source.addTextChangedListener(changed);
        target.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) { result.setText("Compile to check and save this target. Nothing has been uploaded."); }
            public void onNothingSelected(AdapterView<?> parent) { }
        });
        body(card, "Commands: STRING, DELAY, ENTER, TAB, ESC, BACKSPACE, DELETE, arrow/navigation keys and CTRL/SHIFT/ALT/GUI chords. REM adds a comment. No loops; maximum 60 seconds.");
        EditText url = hidField("https://example.com/", false);
        url.setContentDescription("Website URL for the script template");
        url.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        card.addView(url);
        Button template = button("Use website template", false);
        template.setOnClickListener(v -> {
            try { source.setText(HidScript.openUrl(url.getText().toString())); }
            catch (IllegalArgumentException error) { result.setText(error.getMessage()); }
        });
        card.addView(template, new LinearLayout.LayoutParams(-1, dp(50)));
        body(card, "Template replaces the editor. Open a browser on the target first. Browser shortcuts still need testing on each supported OS.");
        hidStatus=body(card,"Connect to check keyboard firmware and ownership.");
        hidStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        hidAccess=body(card,"");
        hidRefresh=button("Refresh keyboard status",false);
        hidRefresh.setOnClickListener(v->{if(service!=null)service.refreshHid();});
        card.addView(hidRefresh,new LinearLayout.LayoutParams(-1,dp(50)));
        hidPair=button("Pair this phone",false);
        hidPair.setOnClickListener(v->{if(service!=null)Toast.makeText(this,service.pairHidPhone(),Toast.LENGTH_LONG).show();});
        card.addView(hidPair,new LinearLayout.LayoutParams(-1,dp(50)));
        hidClaim=button("Request owner claim",false);
        hidClaim.setOnClickListener(v->{if(service!=null)service.requestHidOwnerClaim();});
        card.addView(hidClaim,new LinearLayout.LayoutParams(-1,dp(50)));
        body(card,"Hold the ring button until its LEDs blink, then tap Pair this phone. Enter the six-digit code from the ring in Android’s dialog: first three digits, then last three. Request the owner claim, confirm it by holding the ring button, then Refresh. The ring checks the authenticated bond; tapping Claim alone grants no access.");
        hidUpload=button("Compile & upload current script",true);
        hidUpload.setOnClickListener(v->{
            if(service==null)return;
            try{
                HidScript.Compiled compiled=HidScript.compile(name.getText().toString(),target.getSelectedItemPosition()+1,source.getText().toString());
                prefs.edit().putString("hid_name",name.getText().toString()).putInt("hid_target",target.getSelectedItemPosition()+1).putString("hid_source",source.getText().toString()).apply();
                result.setText("Uploading the current editor contents. Watch the ring acknowledgement below.");
                service.uploadHid(compiled);
            }catch(IllegalArgumentException error){result.setText(error.getMessage());}
        });
        card.addView(hidUpload,new LinearLayout.LayoutParams(-1,dp(50)));
        hidPhone=button("Enter keyboard · this phone",false);
        hidPhone.setOnClickListener(v->{if(service!=null)service.enterHid(HidTransfer.THIS_PHONE);});
        card.addView(hidPhone,new LinearLayout.LayoutParams(-1,dp(50)));
        hidHost=button("Enter keyboard · separate host",false);
        hidHost.setOnClickListener(v->{if(service!=null)service.enterHid(HidTransfer.SEPARATE_HOST);});
        card.addView(hidHost,new LinearLayout.LayoutParams(-1,dp(50)));
        body(card,"Separate host pauses ORBIT auto-connect after the ring confirms keyboard mode. Disconnect the ring in Android Bluetooth settings, then tap the ring button to open pairing on the target. Open a harmless text field first; once connected and armed, another tap runs the script.");
        hidCancel=button("Cancel keyboard execution / upload",false);
        hidCancel.setOnClickListener(v->{if(service!=null)service.cancelHid();});
        card.addView(hidCancel,new LinearLayout.LayoutParams(-1,dp(50)));
        hidExit=button("Exit keyboard mode",false);
        hidExit.setOnClickListener(v->{if(service!=null)service.exitHid();});
        card.addView(hidExit,new LinearLayout.LayoutParams(-1,dp(50)));
        body(card,"After holding to exit, tap Refresh if this phone is still connected. For a separate host, disconnect it and tap Connect here to return to ORBIT. Upload is held in ring RAM and is lost after a reboot.");
        panels[5].addView(card);
        LinearLayout signals = card();
        title(signals, "HID signals", "Outside LEDs, with the digits dark.");
        body(signals, "Pairing: alternating red/green. Connected and armed: two short green pulses every three seconds. Running: one green pulse per second. Done: two green flashes. Error/cancel: three red flashes.");
        body(signals, "Hold the ring button to cancel and return to normal mode at any time in HID mode, even with button lock enabled or the phone disconnected. New host pairing uses a physical confirmation window. Keyboard controls stay disabled on older firmware.");
        panels[5].addView(signals);
    }

    private void refreshHid(){
        if(hidStatus==null)return;
        HidTransfer transfer=service==null?null:service.getHidTransfer();
        boolean available=service!=null && service.isHidAvailable();
        boolean busy=transfer!=null && transfer.isBusy();
        boolean known=transfer!=null && transfer.isStatusKnown();
        boolean owner=service!=null && service.canControlHid();
        int flags=transfer==null?0:transfer.getFlags();
        boolean mode=known && (flags&HidTransfer.HID_MODE)!=0;
        if(service!=null && service.isHidHandoff())hidStatus.setText("Keyboard handed to another host. Disconnect the phone’s Bluetooth link if it remains connected. Auto-connect is paused; tap Connect to return to ORBIT.");
        else if(!available)hidStatus.setText(service!=null && service.isReady()?"Keyboard upload requires the verified 1.02.01 ring firmware. Your existing ring controls remain available.":"Connect to check keyboard firmware and ownership.");
        else hidStatus.setText(transfer.getStatus());
        String access=!known?"Status not confirmed":owner?"Authenticated owner phone":transfer.getRole()==2?"Host connection · owner controls unavailable":"Owner claim or authenticated Bluetooth pairing required";
        if(known)access+=" · "+((flags&HidTransfer.RAM)!=0?"Keyboard ready":"Keyboard unavailable · owner recovery still available")+" · "+((flags&HidTransfer.VALID_PROFILE)!=0?"script loaded":"no script");
        if(mode)access+=" · "+((flags&HidTransfer.SUBSCRIBED)!=0?"host input subscribed":"waiting for host input profile");
        hidAccess.setText(access);
        enabled(hidRefresh,available&&!busy);
        enabled(hidPair,service!=null&&!busy&&!owner);enabled(hidClaim,available&&!busy&&!owner);
        enabled(hidUpload,owner&&!busy&&!mode&&(flags&HidTransfer.RAM)!=0);
        boolean enter=owner&&!busy&&known&&!mode&&(flags&(HidTransfer.RAM|HidTransfer.VALID_PROFILE))==(HidTransfer.RAM|HidTransfer.VALID_PROFILE);
        enabled(hidPhone,enter);enabled(hidHost,enter);
        enabled(hidCancel,owner);enabled(hidExit,owner&&!busy);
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

    private void refreshGestures() {
        boolean controls = service != null && service.isTapReady() && service.supportsTapGestures() && !service.isTapBusy();
        if(tapDirty && controls && TAP_MODES[tapMode.getSelectedItemPosition()]==service.getTapMode()
                && tapThreshold.getProgress()+1==service.getTapThreshold())tapDirty=false;
        if (!tapDirty) {
            tapShownMode = service == null ? 0 : service.getTapMode();
            for (int i = 0; i < TAP_MODES.length; i++) if (TAP_MODES[i] == tapShownMode) tapMode.setSelection(i);
            tapThreshold.setProgress(Math.max(0, Math.min(9, (service == null ? 1 : service.getTapThreshold()) - 1)));
        }
        enabled(tapMode, controls);
        enabled(tapThreshold, controls && service != null && Protocol.tunableGestureFirmware(service.getFirmware()));
        enabled(tapApply, controls);
        tapApply.setText(service!=null&&service.isTapBusy()?"Checking…":"Apply");
        int selectedMode=TAP_MODES[tapMode.getSelectedItemPosition()];
        String guide=selectedMode==2?"Video scrolls down when you tap the finger wearing the ring. Press the ring button to scroll up; hold to stop gestures.":selectedMode==4?"Reader sends sideways page gestures. Choose Video for scrolling up and down.":selectedMode==1?"Music sends media controls. Choose Video for scrolling up and down.":"Gestures are off. Your normal button shortcuts remain available.";
        tapGuide.setText(guide+(service!=null&&Protocol.tunableGestureFirmware(service.getFirmware())?" Higher thresholds need a firmer tap and help reject ordinary hand movement.":" Threshold adjustment needs the latest ring update."));
        enabled(tapRefresh, service != null && service.normalControlsAvailable() && !service.isTapBusy());
        enabled(tapTest, controls && !tapDirty && service.getTapMode() == 2);
        tapStatus.setText((tapDirty ? "Changes not applied. " : "") + (service == null ? "Connect to check gestures." : service.getTapStatus()));
        boolean handoff = service != null && service.canHandoffToLaptop();
        enabled(laptopHandoff, handoff && !tapDirty);
        laptopHelp.setText(handoff ? "Disconnect ORBIT_1337 from this phone in Bluetooth settings, then connect it on the laptop. Hold the ring button to toggle gestures." : "Requires Video mode and the standalone ring update. The hold toggle is available after that update is installed and verified.");
    }

    private void showTapTest() {
        final int[] received = {0};
        final TextView counter = text("Ring input events · 0", 19, ACCENT);
        counter.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        tapTestDialog = new Dialog(this, android.R.style.Theme_Material_NoActionBar) {
            private void countRingInput(MotionEvent event) {
                int action = event.getActionMasked();
                if (ringMotion(event) &&
                        (action == MotionEvent.ACTION_DOWN || action == MotionEvent.ACTION_SCROLL)) {
                    counter.setText("Ring input events · " + (++received[0]));
                }
            }
            @Override public boolean dispatchTouchEvent(MotionEvent event) { countRingInput(event); return super.dispatchTouchEvent(event); }
            @Override public boolean dispatchGenericMotionEvent(MotionEvent event) { countRingInput(event); return super.dispatchGenericMotionEvent(event); }
        };
        LinearLayout page = column();
        page.setBackgroundColor(BG);
        page.setPadding(dp(20), dp(20), dp(20), dp(12));
        page.setFitsSystemWindows(true);
        title(page, "Try your ring", "In Video mode, tap the finger wearing your ring. Watch for movement through the numbered rows.");
        page.addView(counter);
        body(page, "Only ring touches or wheel events count. Phone swipes do not. Zero means this screen has not received matching input.");
        ScrollView list = new ScrollView(this);
        LinearLayout rows = column();
        for (int i = 1; i <= 60; i++) {
            TextView line = text(String.format(Locale.US, "%02d   ·   Ring test", i), 18, TEXT);
            line.setGravity(Gravity.CENTER_VERTICAL);
            line.setPadding(dp(16), 0, dp(16), 0);
            line.setBackgroundColor(i % 2 == 0 ? CARD : BG);
            rows.addView(line, new LinearLayout.LayoutParams(-1, dp(72)));
        }
        list.addView(rows);
        LinearLayout.LayoutParams listParams = new LinearLayout.LayoutParams(-1, 0, 1);
        listParams.topMargin = dp(16);
        listParams.bottomMargin = dp(12);
        page.addView(list, listParams);
        Button close = button("Done", true);
        close.setOnClickListener(v -> tapTestDialog.dismiss());
        page.addView(close, new LinearLayout.LayoutParams(-1, dp(50)));
        tapTestDialog.setContentView(page);
        tapTestDialog.show();
        tapTestDialog.getWindow().setLayout(-1, -1);
        tapTestDialog.getWindow().setStatusBarColor(BG);
        tapTestDialog.getWindow().setNavigationBarColor(BG);
        tapTestDialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
    }

    private static boolean ringMotion(MotionEvent event) {
        InputDevice input=event.getDevice();
        String name=input==null||input.getName()==null?"":input.getName().toUpperCase(Locale.ROOT);
        return name.contains("COLMI R12")||name.contains("ORBIT_1337");
    }
    @Override public boolean dispatchTouchEvent(MotionEvent event) {
        return ringMotion(event)||super.dispatchTouchEvent(event);
    }
    @Override public boolean dispatchGenericMotionEvent(MotionEvent event) {
        return ringMotion(event)||super.dispatchGenericMotionEvent(event);
    }

    private void selectTab(int selected) {
        for (int i = 0; i < panels.length; i++) {
            panels[i].setVisibility(i == selected ? View.VISIBLE : View.GONE);
            tabs[i].setSelected(i == selected);
            tabs[i].setTextColor(i == selected ? ACCENT : MUTED);
            tabs[i].setBackground(shape(i == selected ? 0xff1b3440 : 0xff0e1825, i == selected ? 0xff2c5b62 : 0xff0e1825, 12));
        }
        if (selected != 0) {
            message.clearFocus();
            ((InputMethodManager) getSystemService(INPUT_METHOD_SERVICE)).hideSoftInputFromWindow(message.getWindowToken(), 0);
        }
    }

    private void refresh() {
        if (status == null) return;
        refreshing = true;
        boolean ready = service != null && service.isReady();
        String currentStatus = service == null ? "Disconnected" : service.getStatus();
        status.setText(currentStatus == null || currentStatus.isEmpty() ? "Disconnected" : currentStatus);
        status.setTextColor(ready ? ACCENT : TEXT);
        boolean connecting = currentStatus != null && (currentStatus.startsWith("Connecting") || currentStatus.startsWith("Checking") || currentStatus.startsWith("Disconnecting"));
        connect.setText(ready ? "Disconnect" : connecting ? "Connecting…" : "Connect");
        enabled(connect, !connecting);
        int charge = service == null ? -1 : service.getBattery();
        battery.setText(charge >= 0 ? charge + "%" : "—");
        battery.setTextColor(Protocol.lowBattery(charge)?0xffffae8e:ACCENT);
        battery.setContentDescription(charge >= 0 ? "Ring battery " + charge + " percent"+(Protocol.lowBattery(charge)?", charge soon":"") : "Battery unavailable");
        batteryLow.setVisibility(Protocol.lowBattery(charge)?View.VISIBLE:View.GONE);
        autoConnect.setEnabled(service!=null);autoConnect.setChecked(service==null?prefs.getBoolean("auto_connect",true):service.autoConnectEnabled());
        connectionHint.setText(autoConnect.isChecked() && service!=null && service.autoConnectPaused()?"Paused after Disconnect. Tap Connect to resume.":autoConnect.isChecked()?"Connect on opening and after phone restart. Retry if the ring goes out of range.":"Connect manually using the button above.");
        device.setText(service!=null && !service.getDeviceName().isEmpty()?service.getDeviceName():Protocol.NAME);
        preview.setFrame(service == null ? "" : service.getPreview(), ready);
        displayMode.setText(!ready ? "CONNECT TO SEE YOUR DISPLAY" : service.isPaused() ? "SCROLL PAUSED" : service.isScrolling() ? "LIVE DISPLAY · SCROLLING" : "LIVE DISPLAY");
        boolean normal=service!=null && service.normalControlsAvailable();
        enabled(show, normal);
        enabled(scroll, normal);
        enabled(stop, normal);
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
        buttonLock.setEnabled(exclusive);
        buttonLock.setChecked(locked);
        buttonAvailability.setText(!ready ? "Connect your ring to configure its button." : exclusive ? !service.isButtonModeApplied() ? "Applying button mode…" : locked ? "Button locked. Your display and lights still work." : service.isGestureButtonMode() ? "Gesture controls: press up; hold pauses gestures. Your shortcuts return when gestures are off." : "Your shortcuts control the button. Stock pages are paused." : buttonControls ? "Button lock needs the updated ring firmware." : "Button shortcuts are not available on this ring yet.");
        for (int i = 0; i < gestures.length; i++) {
            gestures[i].setEnabled(buttonControls && !locked);
            gestures[i].setAlpha(buttonControls && !locked ? 1f : .5f);
            String action = service == null ? prefs.getString("button_"+GESTURES[i],i==0?"speed":i==1?"pause":"preset") : service.getButtonAction(GESTURES[i]);
            for (int j = 0; j < ACTIONS.length; j++) if (ACTIONS[j].equals(action)) gestures[i].setSelection(j);
        }
        String last = service == null ? "" : service.getLastButton();
        lastButton.setText(last == null || last.isEmpty() ? "No button press yet." : "Last gesture · " + last);
        presetLabel.setText(prefs.getString("preset", "HELLO FROM YOUR RING"));
        boolean ledControls = ready && service.hasLedControls();
        ledAvailability.setText(!ready ? "Connect your ring to check LED availability." : ledControls ? "Outer LED control is available." : "Outer LED control is not available on this ring yet.");
        ledsOnly.setEnabled(service!=null);
        ledsOnly.setChecked(service!=null&&service.ledOnly());
        enabled(red, ledControls);
        enabled(green, ledControls);
        enabled(ledsOff, ledControls);
        notificationLeds.setEnabled(service!=null);
        notificationLeds.setChecked(service==null || service.notificationLedsEnabled());
        notificationLedStatus.setText(service==null?"Connect your ring to show pending alerts.":service.isNotificationBlinking()?"Blinking · "+(service.getUnreadMessages()>0?"messages ":"")+(service.getRedAlerts()>0?"Protect+ / missed call":""):service.notificationLedsEnabled()&&service.notificationLightsExpired()?"Lights stopped after five minutes. A new alert can restart them.":"No matching alerts, or notification lights are paused.");
        notifications.setEnabled(service != null);
        notifications.setChecked(service != null && service.notificationsEnabled());
        appNamesOnly.setEnabled(service!=null);
        appNamesOnly.setChecked(service!=null&&service.notificationAppOnly());
        boolean allowed = notificationAccess();
        boolean forwarding = service != null && service.notificationsEnabled();
        accessLabel.setText(!allowed ? "Android notification access is required." : !forwarding ? "Access granted. Forwarding is off." : !ready ? "Access granted. Connect your ring to start forwarding." : "Access granted. New notifications will appear on your ring.");
        accessLabel.setTextColor(allowed ? ACCENT : MUTED);
        access.setText(allowed ? "Manage notification access" : "Allow notification access");
        refreshGestures();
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
        if (value != null && service != null && service.isReady()) {
            service.sendText(scrolling ? value : value.substring(0, Math.min(5, value.length())), scrolling);
            message.clearFocus();
            ((InputMethodManager) getSystemService(INPUT_METHOD_SERVICE)).hideSoftInputFromWindow(message.getWindowToken(), 0);
        }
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
        layout.setPadding(dp(18), dp(18), dp(18), dp(18));
        layout.setBackground(shape(CARD, BORDER, 18));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = dp(12);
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
        TextView heading = text(title, 19, TEXT);
        heading.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        if (Build.VERSION.SDK_INT >= 28) heading.setAccessibilityHeading(true);
        parent.addView(heading);
        TextView subtitle = body(parent, description);
        subtitle.setPadding(0, dp(6), 0, dp(16));
    }
    private TextView body(LinearLayout parent, String value) {
        TextView view = text(value, 13, MUTED);
        view.setPadding(0, dp(10), 0, 0);
        parent.addView(view);
        return view;
    }
    private Button button(String label, boolean primary) {
        Button button = new Button(this);
        button.setText(label);
        button.setTextSize(13);
        button.setTextColor(primary ? 0xff09251f : TEXT);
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
        button.setBackground(new RippleDrawable(ColorStateList.valueOf(0x3365f4df), shape(primary ? ACCENT : 0xff172839, primary ? ACCENT : 0xff2a4356, 12), null));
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
        row.addView(left, new LinearLayout.LayoutParams(0, dp(50), 1));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(50), 1);
        lp.leftMargin = dp(8);
        row.addView(right, lp);
    }
    private void enabled(View view, boolean enabled) { view.setEnabled(enabled); view.setAlpha(enabled ? 1 : .42f); }
    private int dp(float value) { return Math.round(value * getResources().getDisplayMetrics().density); }
    private void toast(String value) { Toast.makeText(this, value, Toast.LENGTH_LONG).show(); }
}
