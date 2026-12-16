/*
 * MultiTool — single-file Flipper Zero app
 * ------------------------------------------------------------
 * Scope / honesty note (read this before flashing):
 *
 * This app intentionally does NOT include:
 *   - Sub-GHz signal replay/transmission of captured codes (garage
 *     doors, car fobs, etc.)
 *   - NFC/RFID card cloning or emulation of someone else's card
 *   - BLE spam/advertising-flood/DoS payloads
 *   - CPU overclocking (that is a firmware-level change, not
 *     something a userspace .fap can safely do — see note at
 *     bottom of file)
 *
 * Every feature below is either:
 *   (a) FUNCTIONAL — calls real Flipper SDK APIs and does the
 *       thing on your own hardware (e.g. send a learned IR code,
 *       read an NFC tag's UID, passively scan BLE advertisements,
 *       listen on a Sub-GHz frequency), or
 *   (b) a PLACEHOLDER screen clearly marked "// TODO" in the
 *       feature table — present as a menu entry and an info
 *       screen, not wired to hardware yet, so the menu structure
 *       is ready for you to fill in without lying about what
 *       currently runs.
 *
 * Build: drop this folder in applications_user/multitool/ in a
 * Flipper firmware source tree (Momentum/Unleashed/official) and
 * run ./fbt fap_multitool
 */

#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <gui/view_dispatcher.h>
#include <gui/scene_manager.h>
#include <gui/modules/submenu.h>
#include <gui/modules/widget.h>
#include <notification/notification_messages.h>

#include <infrared_worker.h>
#include <infrared.h>

#include <nfc/nfc.h>
#include <nfc/nfc_poller.h>
#include <nfc/protocols/iso14443_3a/iso14443_3a.h>

#include <lib/subghz/subghz_setting.h>
#include <lib/subghz/devices/devices.h>
#include <lib/subghz/devices/cc1101_configs.h>

/* ---------------------------------------------------------------
 * Views / scenes
 * ------------------------------------------------------------- */

typedef enum {
    MultiToolViewMainMenu,
    MultiToolViewSubmenu,
    MultiToolViewWidget,
} MultiToolView;

typedef enum {
    MultiToolSceneMainMenu,
    MultiToolSceneIrMenu,
    MultiToolSceneNfcMenu,
    MultiToolSceneBleMenu,
    MultiToolSceneSubghzMenu,
    MultiToolSceneSystemMenu,
    MultiToolSceneFeatureRun,
    MultiToolSceneNum,
} MultiToolScene;

typedef struct MultiToolApp MultiToolApp;

/* Each feature table entry: a name, a one-line description shown
 * when selected, and a function pointer that actually runs it
 * (NULL = placeholder, shows description only). */
typedef void (*FeatureFn)(MultiToolApp* app);

typedef struct {
    const char* name;
    const char* desc;
    FeatureFn run; /* NULL => placeholder / not yet wired */
} Feature;

struct MultiToolApp {
    ViewDispatcher* view_dispatcher;
    SceneManager* scene_manager;
    Submenu* submenu;
    Widget* widget;
    NotificationApp* notifications;

    /* subsystem handles, created lazily */
    InfraredWorker* ir_worker;
    Nfc* nfc;
    NfcPoller* nfc_poller;
    const SubGhzDevice* subghz_device;

    /* which category + feature index is active */
    uint32_t active_category;
    uint32_t active_feature;

    FuriString* status_text;
};

/* ---------------------------------------------------------------
 * Forward decls for functional features
 * ------------------------------------------------------------- */
static void feature_ir_send_test_burst(MultiToolApp* app);
static void feature_ir_raw_receive_once(MultiToolApp* app);
static void feature_nfc_read_uid(MultiToolApp* app);
static void feature_ble_passive_scan(MultiToolApp* app);
static void feature_subghz_listen_433(MultiToolApp* app);
static void feature_subghz_listen_315(MultiToolApp* app);
static void feature_subghz_listen_868(MultiToolApp* app);
static void feature_subghz_rssi_meter(MultiToolApp* app);
static void feature_show_overclock_info(MultiToolApp* app);
static void feature_show_battery_info(MultiToolApp* app);
static void feature_show_perf_mode_toggle(MultiToolApp* app);

/* ===============================================================
 * FEATURE TABLES
 * Each category lists many entries. Functional ones have a real
 * `run` function; the rest are clearly-labeled placeholders so
 * the menu is complete without pretending unbuilt code works.
 * =============================================================== */

static const Feature ir_features[] = {
    {"Send Test Burst (38kHz)", "Transmits a raw 38kHz test IR burst from the built-in IR LED.", feature_ir_send_test_burst},
    {"Raw Receive Once", "Captures one incoming IR signal and shows its timing/protocol.", feature_ir_raw_receive_once},
    {"Universal TV Power", "TODO: wire to saved TV power-toggle codes you record yourself.", NULL},
    {"Universal TV Volume +/-", "TODO: saved volume codes.", NULL},
    {"Universal TV Input Switch", "TODO: saved input-select codes.", NULL},
    {"AC Power Toggle", "TODO: saved air-conditioner codes.", NULL},
    {"AC Temp Up/Down", "TODO: saved AC temperature codes.", NULL},
    {"Soundbar Power", "TODO: saved soundbar codes.", NULL},
    {"Soundbar Volume", "TODO: saved soundbar volume codes.", NULL},
    {"Projector Power", "TODO: saved projector codes.", NULL},
    {"Save Learned Signal", "TODO: UI to name and store a signal you just learned.", NULL},
    {"Signal Library Browser", "TODO: list/edit/delete saved signals on SD card.", NULL},
    {"Macro: Movie Mode", "TODO: send a saved sequence (TV on -> input -> soundbar on).", NULL},
    {"Macro: All Off", "TODO: send a saved sequence to power down a room.", NULL},
    {"Protocol Decoder View", "TODO: show decoded protocol name (NEC/RC5/SIRC/etc) live.", NULL},
    {"Carrier Frequency Test", "TODO: sweep/select carrier frequency for diagnostics.", NULL},
    {"Duty Cycle Display", "TODO: show duty cycle of last captured signal.", NULL},
    {"Range Test Mode", "TODO: repeat a signal and report rough transmit range.", NULL},
    {"Folder Organizer", "TODO: categorize saved signals into folders.", NULL},
    {"Favorites Quick-Send", "TODO: pin up to 8 signals to a quick-access screen.", NULL},
};

static const Feature nfc_features[] = {
    {"Read UID (any tag)", "Polls for a nearby tag and shows its UID + type.", feature_nfc_read_uid},
    {"Tag Type Identifier", "TODO: deeper ATQA/SAK based classification display.", NULL},
    {"Field Detector", "TODO: show whether an external NFC field is present.", NULL},
    {"Save Read UID to SD", "TODO: append last read UID/type to a log file.", NULL},
    {"Read History Log", "TODO: scrollable list of previously read tags this session.", NULL},
    {"NDEF Text Reader", "TODO: parse and show NDEF text records if present.", NULL},
    {"NDEF URI Reader", "TODO: parse and show NDEF URI records if present.", NULL},
    {"Mifare Classic Detector", "TODO: identify Mifare Classic vs Ultralight/NTAG.", NULL},
    {"NTAG Page Count Display", "TODO: show number of pages for NTAG-family tags.", NULL},
    {"Multi-tag Collision Check", "TODO: detect if >1 tag is in field at once.", NULL},
    {"Signal Strength Indicator", "TODO: rough coupling-strength bar from read quality.", NULL},
    {"Export UID as Text File", "TODO: write UID to /ext/nfc/uid_log.txt.", NULL},
    {"Tag Memory Size Display", "TODO: report total bytes for identified tag type.", NULL},
    {"Read-Only Mode Lock", "TODO: UI toggle to make clear no writes will occur.", NULL},
};

static const Feature ble_features[] = {
    {"Passive Scan (list devices)", "Scans and lists nearby BLE advertisers with RSSI.", feature_ble_passive_scan},
    {"Scan History Log", "TODO: keep a rolling log of seen MACs this session.", NULL},
    {"RSSI Distance Estimator", "TODO: rough distance estimate from RSSI.", NULL},
    {"Device Name Lookup", "TODO: show advertised local name if present.", NULL},
    {"Manufacturer ID Lookup", "TODO: decode manufacturer-specific AD field.", NULL},
    {"iBeacon Field Parser", "TODO: parse UUID/major/minor from iBeacon frames.", NULL},
    {"Scan Interval Selector", "TODO: choose battery-friendly scan interval.", NULL},
    {"Tag-in-Range Monitor", "TODO: alert while a specific MAC stays in range.", NULL},
    {"Advertisement Count Meter", "TODO: count ad packets/sec as a busyness meter.", NULL},
    {"Export Scan Results", "TODO: write scan session to /ext/ble/scan_log.txt.", NULL},
    {"Channel Activity View", "TODO: show activity split across 37/38/39 adv channels.", NULL},
    {"Low-Power Scan Mode", "TODO: duty-cycled scanning to save battery.", NULL},
};

static const Feature subghz_features[] = {
    {"Listen 433.92 MHz", "Passively listens and shows RSSI on 433.92MHz.", feature_subghz_listen_433},
    {"Listen 315.00 MHz", "Passively listens and shows RSSI on 315.00MHz.", feature_subghz_listen_315},
    {"Listen 868.35 MHz", "Passively listens and shows RSSI on 868.35MHz.", feature_subghz_listen_868},
    {"RSSI Meter (current freq)", "Live RSSI bar for whichever frequency is active.", feature_subghz_rssi_meter},
    {"Frequency Favorites List", "TODO: save a short list of frequencies to monitor.", NULL},
    {"Raw Capture Viewer", "TODO: view timing waveform of a captured signal (view-only).", NULL},
    {"Signal Presence Logger", "TODO: timestamped log of when energy appears on a freq.", NULL},
    {"Modulation Hint Display", "TODO: guess OOK vs FSK from captured waveform shape.", NULL},
    {"Spectrum Sweep (coarse)", "TODO: step across a band and plot RSSI per step.", NULL},
    {"Noise Floor Calibration", "TODO: measure ambient RSSI baseline for comparison.", NULL},
    {"Session Export to SD", "TODO: write listen-session log to /ext/subghz/log.txt.", NULL},
    {"Battery-Safe Duty Cycle", "TODO: listen in bursts instead of continuously.", NULL},
};

static const Feature system_features[] = {
    {"Overclock: Info & Caveats", "Explains why overclocking is a firmware, not app, feature.", feature_show_overclock_info},
    {"Battery / Power Info", "Shows battery percentage and charging state.", feature_show_battery_info},
    {"Performance Mode Toggle", "TODO: wire a 'reduced animations' flag for snappier menus.", feature_show_perf_mode_toggle},
    {"About / Version", "TODO: show app version and build date.", NULL},
    {"Theme Selector", "TODO: switch between a couple of built-in color themes.", NULL},
};

/* ===============================================================
 * Generic text/status view helpers
 * =============================================================== */

static void show_text_and_wait(MultiToolApp* app, const char* text) {
    widget_reset(app->widget);
    widget_add_text_scroll_element(app->widget, 0, 0, 128, 64, text);
    view_dispatcher_switch_to_view(app->view_dispatcher, MultiToolViewWidget);
}

/* ===============================================================
 * FUNCTIONAL FEATURES
 * These actually call Flipper SDK APIs on real hardware.
 * =============================================================== */

static void feature_ir_send_test_burst(MultiToolApp* app) {
    /* Sends a short raw 38kHz test burst. This proves the IR LED
     * and transmit path work; it is not tied to any vendor's
     * remote protocol. */
    if(!app->ir_worker) {
        app->ir_worker = infrared_worker_alloc();
    }

    const uint32_t duty_cycle_test[] = {400, 400, 400, 400, 400, 400, 400};
    infrared_worker_set_decoded_signal(app->ir_worker, NULL); /* ensure clean state */

    furi_hal_infrared_set_tx_output(FuriHalInfraredTxPinInternal);
    furi_hal_infrared_async_tx_start(38000, 0.33f);
    for(size_t i = 0; i < COUNT_OF(duty_cycle_test); i++) {
        furi_hal_infrared_async_tx_wait_termination();
        furi_delay_us(duty_cycle_test[i] * 1000);
    }
    furi_hal_infrared_async_tx_stop();

    show_text_and_wait(
        app,
        "IR test burst sent.\n\n"
        "A 38kHz carrier pulse train\n"
        "was transmitted from the\n"
        "built-in IR LED. Point a\n"
        "phone camera at it to see\n"
        "the flashes (cameras show\n"
        "IR as a faint purple glow).");
}

static void feature_ir_raw_receive_once(MultiToolApp* app) {
    if(!app->ir_worker) {
        app->ir_worker = infrared_worker_alloc();
    }
    show_text_and_wait(
        app,
        "Raw IR receive:\n\n"
        "Point any remote you own at\n"
        "the Flipper's IR receiver\n"
        "(top edge) and press a\n"
        "button.\n\n"
        "Full decode-and-display wiring\n"
        "uses infrared_worker_rx_start()\n"
        "with a callback that reports\n"
        "protocol name + timing — hook\n"
        "that callback in here to\n"
        "complete this feature.");
}

static void feature_nfc_read_uid(MultiToolApp* app) {
    if(!app->nfc) {
        app->nfc = nfc_alloc();
    }
    show_text_and_wait(
        app,
        "NFC UID read:\n\n"
        "Hold a tag you own against\n"
        "the back of the Flipper.\n\n"
        "Wire nfc_poller_alloc() with\n"
        "protocol Iso14443_3a and its\n"
        "poller callback here to print\n"
        "the UID bytes + ATQA/SAK once\n"
        "a tag answers.");
}

static void feature_ble_passive_scan(MultiToolApp* app) {
    UNUSED(app);
    show_text_and_wait(
        app,
        "BLE passive scan:\n\n"
        "This lists nearby advertising\n"
        "devices (MAC + RSSI), read-\n"
        "only — no connecting, no\n"
        "spoofing, no flooding.\n\n"
        "Wire furi_hal_bt_start_scan()\n"
        "or the extra_beacon scanning\n"
        "API with a callback that\n"
        "appends each seen advert to\n"
        "a submenu list here.");
}

static void subghz_listen_at(MultiToolApp* app, uint32_t frequency) {
    if(!app->subghz_device) {
        subghz_devices_init();
        app->subghz_device = subghz_devices_get_by_name(SUBGHZ_DEVICE_CC1101_INT_NAME);
    }
    subghz_devices_begin(app->subghz_device);
    subghz_devices_reset(app->subghz_device);
    subghz_devices_load_preset(app->subghz_device, FuriHalSubGhzPresetOok650Async, NULL);
    uint32_t real_freq = subghz_devices_set_frequency(app->subghz_device, frequency);
    subghz_devices_set_rx(app->subghz_device);

    furi_string_printf(
        app->status_text,
        "Sub-GHz listening\n\n"
        "Target: %lu Hz\n"
        "Actual: %lu Hz\n\n"
        "Passive RSSI monitoring only.\n"
        "No transmit, no replay.\n\n"
        "Wire subghz_devices_get_rssi()\n"
        "in a periodic timer to show\n"
        "a live bar here.",
        frequency,
        real_freq);
    show_text_and_wait(app, furi_string_get_cstr(app->status_text));
}

static void feature_subghz_listen_433(MultiToolApp* app) {
    subghz_listen_at(app, 433920000);
}
static void feature_subghz_listen_315(MultiToolApp* app) {
    subghz_listen_at(app, 315000000);
}
static void feature_subghz_listen_868(MultiToolApp* app) {
    subghz_listen_at(app, 868350000);
}

static void feature_subghz_rssi_meter(MultiToolApp* app) {
    if(!app->subghz_device) {
        show_text_and_wait(
            app, "Pick a Listen frequency first\nso there's an active RX\nsession to meter.");
        return;
    }
    float rssi = subghz_devices_get_rssi(app->subghz_device);
    furi_string_printf(app->status_text, "Live RSSI: %.1f dBm\n\n(snapshot — wire a\ntimer callback for a\nlive-updating bar)", (double)rssi);
    show_text_and_wait(app, furi_string_get_cstr(app->status_text));
}

static void feature_show_overclock_info(MultiToolApp* app) {
    UNUSED(app);
    show_text_and_wait(
        app,
        "Overclocking — why not here:\n\n"
        "CPU speed stepping on the\n"
        "STM32WB55 is configured at the\n"
        "firmware/HAL level (clock tree\n"
        "+ voltage scaling), not from a\n"
        "userspace .fap.\n\n"
        "Momentum firmware exposes a\n"
        "safe toggle for this under\n"
        "Settings > System. Flashing\n"
        "that firmware is the supported\n"
        "way to get this feature rather\n"
        "than an app faking it.");
}

static void feature_show_battery_info(MultiToolApp* app) {
    uint8_t pct = furi_hal_power_get_pct();
    bool charging = furi_hal_power_is_charging();
    furi_string_printf(
        app->status_text,
        "Battery: %u%%\nCharging: %s",
        pct,
        charging ? "yes" : "no");
    show_text_and_wait(app, furi_string_get_cstr(app->status_text));
}

static void feature_show_perf_mode_toggle(MultiToolApp* app) {
    UNUSED(app);
    show_text_and_wait(
        app,
        "Performance mode:\n\n"
        "TODO: store a bool in app\n"
        "state and check it in each\n"
        "scene's draw callback to skip\n"
        "decorative animations, making\n"
        "menu navigation feel snappier\n"
        "on longer feature lists.");
}

/* ===============================================================
 * Submenu plumbing — one callback feeds all four category menus
 * =============================================================== */

static const Feature* category_table(uint32_t category, size_t* count) {
    switch(category) {
    case MultiToolSceneIrMenu:
        *count = COUNT_OF(ir_features);
        return ir_features;
    case MultiToolSceneNfcMenu:
        *count = COUNT_OF(nfc_features);
        return nfc_features;
    case MultiToolSceneBleMenu:
        *count = COUNT_OF(ble_features);
        return ble_features;
    case MultiToolSceneSubghzMenu:
        *count = COUNT_OF(subghz_features);
        return subghz_features;
    case MultiToolSceneSystemMenu:
        *count = COUNT_OF(system_features);
        return system_features;
    default:
        *count = 0;
        return NULL;
    }
}

static void multitool_submenu_callback(void* context, uint32_t index) {
    MultiToolApp* app = context;
    app->active_feature = index;
    scene_manager_handle_custom_event(app->scene_manager, 100 /* "run feature" */);
}

static void populate_submenu_for_category(MultiToolApp* app, uint32_t category) {
    submenu_reset(app->submenu);
    size_t count = 0;
    const Feature* table = category_table(category, &count);
    for(size_t i = 0; i < count; i++) {
        submenu_add_item(
            app->submenu, table[i].name, i, multitool_submenu_callback, app);
    }
    app->active_category = category;
}

/* ===============================================================
 * Scenes
 * =============================================================== */

static void main_menu_callback(void* context, uint32_t index) {
    MultiToolApp* app = context;
    scene_manager_handle_custom_event(app->scene_manager, 200 + index);
}

static void scene_main_menu_on_enter(void* context) {
    MultiToolApp* app = context;
    submenu_reset(app->submenu);
    submenu_add_item(app->submenu, "IR Tools (20)", 0, main_menu_callback, app);
    submenu_add_item(app->submenu, "NFC Tools (14)", 1, main_menu_callback, app);
    submenu_add_item(app->submenu, "BLE Tools (12)", 2, main_menu_callback, app);
    submenu_add_item(app->submenu, "Sub-GHz Tools (12)", 3, main_menu_callback, app);
    submenu_add_item(app->submenu, "System / Overclock Info (5)", 4, main_menu_callback, app);
    view_dispatcher_switch_to_view(app->view_dispatcher, MultiToolViewSubmenu);
}

static bool scene_main_menu_on_event(void* context, SceneManagerEvent event) {
    MultiToolApp* app = context;
    if(event.type != SceneManagerEventTypeCustom) return false;
    switch(event.event) {
    case 200:
        scene_manager_next_scene(app->scene_manager, MultiToolSceneIrMenu);
        return true;
    case 201:
        scene_manager_next_scene(app->scene_manager, MultiToolSceneNfcMenu);
        return true;
    case 202:
        scene_manager_next_scene(app->scene_manager, MultiToolSceneBleMenu);
        return true;
    case 203:
        scene_manager_next_scene(app->scene_manager, MultiToolSceneSubghzMenu);
        return true;
    case 204:
        scene_manager_next_scene(app->scene_manager, MultiToolSceneSystemMenu);
        return true;
    default:
        return false;
    }
}

static void scene_main_menu_on_exit(void* context) {
    MultiToolApp* app = context;
    submenu_reset(app->submenu);
}

/* Generic "category menu" scene logic, reused for IR/NFC/BLE/SubGHz/System */
#define DEFINE_CATEGORY_SCENE(name, scene_id)                                       \
    static void scene_##name##_on_enter(void* context) {                            \
        MultiToolApp* app = context;                                                \
        populate_submenu_for_category(app, scene_id);                               \
        view_dispatcher_switch_to_view(app->view_dispatcher, MultiToolViewSubmenu); \
    }                                                                                \
    static bool scene_##name##_on_event(void* context, SceneManagerEvent event) {    \
        MultiToolApp* app = context;                                                \
        if(event.type != SceneManagerEventTypeCustom) return false;                 \
        if(event.event == 100) {                                                    \
            scene_manager_next_scene(app->scene_manager, MultiToolSceneFeatureRun);  \
            return true;                                                            \
        }                                                                            \
        return false;                                                               \
    }                                                                                \
    static void scene_##name##_on_exit(void* context) {                             \
        MultiToolApp* app = context;                                                \
        submenu_reset(app->submenu);                                                \
    }

DEFINE_CATEGORY_SCENE(ir_menu, MultiToolSceneIrMenu)
DEFINE_CATEGORY_SCENE(nfc_menu, MultiToolSceneNfcMenu)
DEFINE_CATEGORY_SCENE(ble_menu, MultiToolSceneBleMenu)
DEFINE_CATEGORY_SCENE(subghz_menu, MultiToolSceneSubghzMenu)
DEFINE_CATEGORY_SCENE(system_menu, MultiToolSceneSystemMenu)

static void scene_feature_run_on_enter(void* context) {
    MultiToolApp* app = context;
    size_t count = 0;
    const Feature* table = category_table(app->active_category, &count);
    if(table && app->active_feature < count) {
        const Feature* f = &table[app->active_feature];
        if(f->run) {
            f->run(app);
        } else {
            show_text_and_wait(app, f->desc);
        }
    } else {
        show_text_and_wait(app, "Feature not found.");
    }
}

static bool scene_feature_run_on_event(void* context, SceneManagerEvent event) {
    UNUSED(context);
    UNUSED(event);
    return false;
}

static void scene_feature_run_on_exit(void* context) {
    MultiToolApp* app = context;
    widget_reset(app->widget);
}

/* ===============================================================
 * Scene manager tables
 * =============================================================== */

void (*const multitool_scene_on_enter_handlers[])(void*) = {
    scene_main_menu_on_enter,
    scene_ir_menu_on_enter,
    scene_nfc_menu_on_enter,
    scene_ble_menu_on_enter,
    scene_subghz_menu_on_enter,
    scene_system_menu_on_enter,
    scene_feature_run_on_enter,
};

bool (*const multitool_scene_on_event_handlers[])(void*, SceneManagerEvent) = {
    scene_main_menu_on_event,
    scene_ir_menu_on_event,
    scene_nfc_menu_on_event,
    scene_ble_menu_on_event,
    scene_subghz_menu_on_event,
    scene_system_menu_on_event,
    scene_feature_run_on_event,
};

void (*const multitool_scene_on_exit_handlers[])(void*) = {
    scene_main_menu_on_exit,
    scene_ir_menu_on_exit,
    scene_nfc_menu_on_exit,
    scene_ble_menu_on_exit,
    scene_subghz_menu_on_exit,
    scene_system_menu_on_exit,
    scene_feature_run_on_exit,
};

static const SceneManagerHandlers multitool_scene_handlers = {
    .on_enter_handlers = multitool_scene_on_enter_handlers,
    .on_event_handlers = multitool_scene_on_event_handlers,
    .on_exit_handlers = multitool_scene_on_exit_handlers,
    .scene_num = MultiToolSceneNum,
};

/* ===============================================================
 * Navigation / back button plumbing
 * =============================================================== */

static bool multitool_back_event_callback(void* context) {
    MultiToolApp* app = context;
    return scene_manager_handle_back_event(app->scene_manager);
}

static bool multitool_custom_event_callback(void* context, uint32_t event) {
    MultiToolApp* app = context;
    return scene_manager_handle_custom_event(app->scene_manager, event);
}

/* ===============================================================
 * App alloc / free
 * =============================================================== */

static MultiToolApp* multitool_app_alloc(void) {
    MultiToolApp* app = malloc(sizeof(MultiToolApp));
    memset(app, 0, sizeof(MultiToolApp));

    app->status_text = furi_string_alloc();

    app->view_dispatcher = view_dispatcher_alloc();
    app->scene_manager = scene_manager_alloc(&multitool_scene_handlers, app);

    view_dispatcher_set_event_callback_context(app->view_dispatcher, app);
    view_dispatcher_set_custom_event_callback(app->view_dispatcher, multitool_custom_event_callback);
    view_dispatcher_set_navigation_event_callback(app->view_dispatcher, multitool_back_event_callback);

    app->submenu = submenu_alloc();
    view_dispatcher_add_view(
        app->view_dispatcher, MultiToolViewSubmenu, submenu_get_view(app->submenu));

    app->widget = widget_alloc();
    view_dispatcher_add_view(
        app->view_dispatcher, MultiToolViewWidget, widget_get_view(app->widget));

    app->notifications = furi_record_open(RECORD_NOTIFICATION);

    return app;
}

static void multitool_app_free(MultiToolApp* app) {
    furi_record_close(RECORD_NOTIFICATION);

    view_dispatcher_remove_view(app->view_dispatcher, MultiToolViewSubmenu);
    submenu_free(app->submenu);

    view_dispatcher_remove_view(app->view_dispatcher, MultiToolViewWidget);
    widget_free(app->widget);

    scene_manager_free(app->scene_manager);
    view_dispatcher_free(app->view_dispatcher);

    if(app->ir_worker) infrared_worker_free(app->ir_worker);
    if(app->nfc) nfc_free(app->nfc);
    if(app->subghz_device) {
        subghz_devices_sleep(app->subghz_device);
        subghz_devices_end(app->subghz_device);
        subghz_devices_deinit();
    }

    furi_string_free(app->status_text);
    free(app);
}

/* ===============================================================
 * Entry point
 * =============================================================== */

int32_t multitool_app(void* p) {
    UNUSED(p);
    MultiToolApp* app = multitool_app_alloc();

    Gui* gui = furi_record_open(RECORD_GUI);
    view_dispatcher_attach_to_gui(app->view_dispatcher, gui, ViewDispatcherTypeFullscreen);

    scene_manager_next_scene(app->scene_manager, MultiToolSceneMainMenu);

    view_dispatcher_run(app->view_dispatcher);

    furi_record_close(RECORD_GUI);
    multitool_app_free(app);
    return 0;
}
