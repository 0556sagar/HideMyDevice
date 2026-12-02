package com.hidemydevice.app;

import android.os.Build;

import java.security.SecureRandom;
import java.util.EnumMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/** Generates plausible, correctly formatted random values. */
final class Randomizer {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String DIGITS = "0123456789";
    private static final String HEX = "0123456789abcdef";
    private static final String SERIAL_CHARS = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";

    /**
     * MCC+MNC, operator name, country ISO, country calling code, zone id and the latitude and
     * longitude of a large city in that country - so a randomised SIM, timezone, region and GPS
     * position all describe the same place. A device whose carrier, clock and coordinates disagree
     * stands out more than one that never spoofed them at all.
     */
    private static final String[][] OPERATORS = {
            {"310260", "T-Mobile", "us", "1", "America/New_York", "40.7128", "-74.0060"},
            {"310410", "AT&T", "us", "1", "America/Chicago", "41.8781", "-87.6298"},
            {"311480", "Verizon", "us", "1", "America/Los_Angeles", "34.0522", "-118.2437"},
            {"302720", "Rogers", "ca", "1", "America/Toronto", "43.6532", "-79.3832"},
            {"23415", "Vodafone UK", "gb", "44", "Europe/London", "51.5074", "-0.1278"},
            {"23410", "O2 - UK", "gb", "44", "Europe/London", "53.4808", "-2.2426"},
            {"26201", "Telekom.de", "de", "49", "Europe/Berlin", "52.5200", "13.4050"},
            {"20801", "Orange F", "fr", "33", "Europe/Paris", "48.8566", "2.3522"},
            {"22210", "Vodafone IT", "it", "39", "Europe/Rome", "41.9028", "12.4964"},
            {"40445", "Airtel", "in", "91", "Asia/Kolkata", "19.0760", "72.8777"},
            {"40470", "Airtel", "in", "91", "Asia/Kolkata", "24.5854", "73.7125"},        // Udaipur City Center
            {"40470", "Airtel", "in", "91", "Asia/Kolkata", "24.5764", "73.6835"},        // Lake Pichola / Old City
            {"40470", "Airtel", "in", "91", "Asia/Kolkata", "24.6005", "73.6780"},        // Fateh Sagar / Ambamata
            {"40470", "Airtel", "in", "91", "Asia/Kolkata", "24.5580", "73.7130"},        // Hiran Magri Sector 4-6
            {"40470", "Airtel", "in", "91", "Asia/Kolkata", "24.5880", "73.7480"},        // Pratap Nagar
            {"40470", "Airtel", "in", "91", "Asia/Kolkata", "24.6210", "73.7150"},        // Sukher / Bhuwana
            {"40470", "Airtel", "in", "91", "Asia/Kolkata", "24.5830", "73.6960"},        // Surajpole / Udiapole
            {"40470", "Airtel", "in", "91", "Asia/Kolkata", "24.6180", "73.8960"},        // Dabok (Udaipur Airport)
// Reliance Jio Rajasthan Circle (MCC+MNC: 405868) - Udaipur Locations
            {"405868", "Jio", "in", "91", "Asia/Kolkata", "24.5854", "73.7125"},          // Udaipur City Center
            {"405868", "Jio", "in", "91", "Asia/Kolkata", "24.5890", "73.6940"},          // Chetak Circle / Hathipole
            {"405868", "Jio", "in", "91", "Asia/Kolkata", "24.6020", "73.7180"},          // Shobhagpura / 100 Ft Rd
            {"405868", "Jio", "in", "91", "Asia/Kolkata", "24.5440", "73.7020"},          // Goverdhan Villas / Savina
            {"405868", "Jio", "in", "91", "Asia/Kolkata", "24.5870", "73.7330"},          // University Rd / Ayad
            {"405868", "Jio", "in", "91", "Asia/Kolkata", "24.5713", "73.6915"},          // Bapu Bazar / Ghantaghar
// Vodafone Idea / Vi Rajasthan Circle (MCC+MNC: 40460) - Udaipur Locations
            {"40460", "Vodafone Idea", "in", "91", "Asia/Kolkata", "24.5854", "73.7125"}, // Udaipur City Center
            {"40460", "Vodafone Idea", "in", "91", "Asia/Kolkata", "24.5960", "73.6910"}, // Fatehpura / Saheli Marg
            {"40460", "Vodafone Idea", "in", "91", "Asia/Kolkata", "24.5650", "73.7060"}, // Reti Stand / Sector 11
            {"40460", "Vodafone Idea", "in", "91", "Asia/Kolkata", "24.5810", "73.7250"}, // Sundarwas / Madri
// BSNL Rajasthan Circle (MCC+MNC: 40459) - Udaipur Locations
            {"40459", "BSNL", "in", "91", "Asia/Kolkata", "24.5854", "73.7125"},          // Udaipur City Center
            {"40459", "BSNL", "in", "91", "Asia/Kolkata", "24.5910", "73.6880"},           // Panchwati / Court Chauraha
        {"405854", "Jio", "in", "91", "Asia/Kolkata", "19.0760", "72.8777"},
        {"405855", "Jio", "in", "91", "Asia/Kolkata", "19.0760", "72.8777"},
        {"40420", "Vodafone Idea", "in", "91", "Asia/Kolkata", "19.0760", "72.8777"},
            {"50501", "Telstra", "au", "61", "Australia/Sydney", "-33.8688", "151.2093"},
    };

    /**
     * One real handset per row: brand, manufacturer, model, device codename, product, board,
     * hardware, build id, build incremental, security patch.
     *
     * <p>The codename and board are what give the spoof away when they are left alone. A device
     * calling itself a Pixel 7 while reporting {@code board=goldfish_x86_64} has told the app both
     * that it is lying and that it is an emulator, so these move together with the model.
     */
    private static final String[][] DEVICES = {
            {"google", "Google", "Pixel 7", "panther", "panther", "panther", "panther", "AP2A.240905.003", "12231197", "2024-09-05"},
            {"google", "Google", "Pixel 6a", "bluejay", "bluejay", "bluejay", "bluejay", "AP2A.240905.003", "12231197", "2024-09-05"},
            {"google", "Google", "Pixel 8 Pro", "husky", "husky", "husky", "husky", "AP2A.240905.003", "12231197", "2024-09-05"},
            {"samsung", "samsung", "SM-S918B", "dm3q", "dm3qxxx", "kalama", "qcom", "UP1A.231005.007", "S918BXXU5CXD1", "2024-08-01"},
            {"samsung", "samsung", "SM-A546B", "a54x", "a54xnaxx", "s5e8835", "s5e8835", "UP1A.231005.007", "A546BXXU5CXD2", "2024-08-01"},
            {"POCO", "Xiaomi", "MZB09C6IN", "ares", "aresin", "mt6893", "mt6893", "TP1A.220624.014", "V14.0.5.0.TKJINXM", "2024-05-01"},         // POCO F3 GT
            {"POCO", "Xiaomi", "22021211RI", "munch", "munch_in", "kona", "qcom", "UKQ1.230804.001", "V816.0.6.0.ULMINXM", "2024-07-01"},        // POCO F4 5G
            {"POCO", "Xiaomi", "23049PCD8I", "marble", "marblein", "taro", "qcom", "UKQ1.230804.001", "V816.0.7.0.UMRINXM", "2024-08-01"},       // POCO F5 5G
            {"POCO", "Xiaomi", "24069PC21I", "peridot", "peridot_in", "pineapple", "qcom", "UKQ1.240116.001", "V816.0.5.0.UNPINXM", "2024-09-01"},// POCO F6 5G
            {"POCO", "Xiaomi", "22111317PI", "redwood", "redwoodin", "lahaina", "qcom", "UKQ1.230804.001", "V816.0.5.0.UMSINXM", "2024-08-01"},  // POCO X5 Pro 5G
            {"POCO", "Xiaomi", "23122PCD1I", "garnet", "garnetin", "parrot", "qcom", "UKQ1.231003.002", "V816.0.6.0.UNRINXM", "2024-08-01"},     // POCO X6 5G
            {"POCO", "Xiaomi", "2311DRK48I", "duchamp", "duchamp_in", "mt6897", "mt6897", "UP1A.230905.011", "V816.0.9.0.UNLINXM", "2024-09-01"},// POCO X6 Pro 5G
            {"POCO", "Xiaomi", "23076PC4BI", "sky", "sky_in", "kalama", "qcom", "UKQ1.230917.001", "V816.0.6.0.UMWINXM", "2024-08-01"},          // POCO M6 Pro 5G
            {"POCO", "Xiaomi", "23128PC33I", "gust", "gust_in", "mt6768", "mt6768", "UP1A.231005.007", "V816.0.4.0.UGPINXM", "2024-07-01"},        // POCO C65

            // Redmi & Xiaomi (Indian Retail Variants)
            {"Redmi", "Xiaomi", "22101316I", "ruby", "rubyin", "mt6877", "mt6877", "UP1A.231005.007", "V816.0.4.0.UMOINXM", "2024-07-01"},       // Redmi Note 12 Pro 5G
            {"Redmi", "Xiaomi", "2312DRA50I", "garnet", "garnetin", "parrot", "qcom", "UKQ1.231003.002", "V816.0.6.0.UNRINXM", "2024-08-01"},    // Redmi Note 13 Pro 5G
            {"Redmi", "Xiaomi", "23090RA98I", "zircon", "zircon_in", "mt6886", "mt6886", "UP1A.230905.011", "V816.0.5.0.UNOINXM", "2024-08-01"}, // Redmi Note 13 Pro+ 5G
            {"Redmi", "Xiaomi", "2312DRN51I", "gold", "gold_in", "mt6833", "mt6833", "UP1A.231005.007", "V816.0.5.0.UNQINXM", "2024-08-01"},     // Redmi Note 13 5G
            {"Redmi", "Xiaomi", "23076RN4BI", "sky", "sky_in", "kalama", "qcom", "UKQ1.230917.001", "V816.0.7.0.UMWINXM", "2024-08-01"},         // Redmi 12 5G
            {"Redmi", "Xiaomi", "2406ERN9CI", "breeze", "breeze_in", "parrot", "qcom", "UKQ1.231003.002", "V816.0.4.0.UNUINXM", "2024-08-01"},   // Redmi 13 5G
            {"Xiaomi", "Xiaomi", "2210132G", "fuxi", "fuxi_in", "kalama", "qcom", "UKQ1.230804.001", "V816.0.8.0.UMCINXM", "2024-09-01"},        // Xiaomi 13 Pro
            {"Xiaomi", "Xiaomi", "23127PN0CG", "houji", "houji_in", "pineapple", "qcom", "UKQ1.231003.002", "V816.0.7.0.UNCINXM", "2024-09-01"}, // Xiaomi 14
            {"Xiaomi", "Xiaomi", "24053PY09I", "chenfeng", "chenfeng_in", "pineapple", "qcom", "UKQ1.240116.001", "V816.0.4.0.UNJINXM", "2024-08-01"}, // Xiaomi 14 CIVI

            // OnePlus (Indian Retail Variants)
            {"OnePlus", "OnePlus", "CPH2447", "OP594DL1", "CPH2447IN", "kalama", "qcom", "UKQ1.230924.001", "CPH2447_14.0.0.810", "2024-08-05"},  // OnePlus 11 5G
            {"OnePlus", "OnePlus", "CPH2487", "OP5913L1", "CPH2487IN", "taro", "qcom", "UKQ1.230924.001", "CPH2487_14.0.0.800", "2024-08-05"},     // OnePlus 11R 5G
            {"OnePlus", "OnePlus", "CPH2573", "OP5961L1", "CPH2573IN", "pineapple", "qcom", "UKQ1.230924.001", "CPH2573_14.0.0.840", "2024-09-05"},// OnePlus 12
            {"OnePlus", "OnePlus", "CPH2585", "OP5958L1", "CPH2585IN", "kalama", "qcom", "UKQ1.230924.001", "CPH2585_14.0.0.830", "2024-09-05"},   // OnePlus 12R
            {"OnePlus", "OnePlus", "CPH2491", "OP595DL1", "CPH2491IN", "mt6983", "mt6983", "UP1A.231005.007", "CPH2491_14.0.0.610", "2024-08-05"}, // OnePlus Nord 3 5G
            {"OnePlus", "OnePlus", "CPH2467", "OP591BL1", "CPH2467IN", "holi", "qcom", "UKQ1.230924.001", "CPH2467_14.0.0.802", "2024-08-05"},     // OnePlus Nord CE 3 Lite
            {"OnePlus", "OnePlus", "CPH2613", "OP5D2BL1", "CPH2613IN", "crow", "qcom", "UKQ1.230924.001", "CPH2613_14.0.1.608", "2024-08-05"},     // OnePlus Nord CE4
            {"OnePlus", "OnePlus", "CPH2661", "OP5D3BL1", "CPH2661IN", "pineapple", "qcom", "UKQ1.230924.001", "CPH2661_14.1.0.402", "2024-09-05"},// OnePlus Nord 4

            // Samsung Galaxy (Indian Retail Variants)
            {"samsung", "samsung", "SM-S918B", "dm3q", "dm3qxx", "kalama", "qcom", "UP1A.231005.007", "S918BXXU6CXH7", "2024-09-01"},           // Galaxy S23 Ultra
            {"samsung", "samsung", "SM-S928B", "e3q", "e3qxxx", "pineapple", "qcom", "UP1A.231005.007", "S928BXXU3AXH7", "2024-09-01"},          // Galaxy S24 Ultra
            {"samsung", "samsung", "SM-S921B", "e1s", "e1sxxx", "s5e9945", "s5e9945", "UP1A.231005.007", "S921BXXU3AXH7", "2024-09-01"},         // Galaxy S24
            {"samsung", "samsung", "SM-S711B", "r11s", "r11sxxx", "s5e9925", "s5e9925", "UP1A.231005.007", "S711BXXU4DXG2", "2024-08-01"},       // Galaxy S23 FE
            {"samsung", "samsung", "SM-A546E", "a54x", "a54xnsxx", "s5e8835", "s5e8835", "UP1A.231005.007", "A546EXXU8CXG1", "2024-08-01"},      // Galaxy A54 5G
            {"samsung", "samsung", "SM-A556E", "a55x", "a55xnsxx", "s5e8845", "s5e8845", "UP1A.231005.007", "A556EXXU4AXH1", "2024-09-01"},      // Galaxy A55 5G
            {"samsung", "samsung", "SM-A356E", "a35x", "a35xnsxx", "s5e8835", "s5e8835", "UP1A.231005.007", "A356EXXU3AXH2", "2024-08-01"},      // Galaxy A35 5G
            {"samsung", "samsung", "SM-M346B", "m34x", "m34xdd", "s5e8825", "s5e8825", "UP1A.231005.007", "M346BXXU4CXF1", "2024-07-01"},        // Galaxy M34 5G
            {"samsung", "samsung", "SM-M356B", "m35x", "m35xdd", "s5e8835", "s5e8835", "UP1A.231005.007", "M356BXXU2AXG3", "2024-08-01"},        // Galaxy M35 5G
            {"samsung", "samsung", "SM-E546B", "f54x", "f54xdd", "s5e8835", "s5e8835", "UP1A.231005.007", "E546BXXU5CXG1", "2024-08-01"},        // Galaxy F54 5G

            // Realme (Indian Retail Variants)
            {"realme", "realme", "RMX3851", "RE5C9CL1", "RMX3851IN", "pineapple", "qcom", "UKQ1.230924.001", "RMX3851_14.0.1.608", "2024-08-05"},// Realme GT 6
            {"realme", "realme", "RMX3853", "RE5C9DL1", "RMX3853IN", "pineapple", "qcom", "UKQ1.230924.001", "RMX3853_14.0.1.605", "2024-08-05"},// Realme GT 6T
            {"realme", "realme", "RMX3840", "RE5C4BL1", "RMX3840IN", "parrot", "qcom", "UKQ1.230924.001", "RMX3840_14.0.0.810", "2024-08-05"},   // Realme 12 Pro+ 5G
            {"realme", "realme", "RMX3842", "RE5C4DL1", "RMX3842IN", "parrot", "qcom", "UKQ1.230924.001", "RMX3842_14.0.0.805", "2024-08-05"},   // Realme 12 Pro 5G
            {"realme", "realme", "RMX3867", "RE5C51L1", "RMX3867IN", "mt6877", "mt6877", "UP1A.231005.007", "RMX3867_14.0.0.512", "2024-07-05"}, // Realme Narzo 70 Pro 5G
            {"realme", "realme", "RMX3997", "RE5C91L1", "RMX3997IN", "mt6835", "mt6835", "UP1A.231005.007", "RMX3997_14.0.0.410", "2024-07-05"}, // Realme P1 5G

            // Vivo & iQOO (Indian Retail Variants)
            {"vivo", "vivo", "V2307", "PD2307F_EX", "PD2307F_EX", "mt6985", "mt6985", "UP1A.231005.007", "PD2307F_EX_A_14.0.12.2", "2024-08-01"}, // Vivo V29 Pro
            {"vivo", "vivo", "V2319", "PD2319F_EX", "PD2319F_EX", "crow", "qcom", "UP1A.231005.007", "PD2319F_EX_A_14.0.11.4", "2024-08-01"},     // Vivo V30
            {"vivo", "vivo", "V2318", "PD2318F_EX", "PD2318F_EX", "mt6985", "mt6985", "UP1A.231005.007", "PD2318F_EX_A_14.0.12.5", "2024-08-01"}, // Vivo V30 Pro
            {"vivo", "vivo", "V2324", "PD2324F_EX", "PD2324F_EX", "mt6989", "mt6989", "UP1A.231005.007", "PD2324F_EX_A_14.0.14.8", "2024-09-01"}, // Vivo X100
            {"vivo", "vivo", "V2332", "PD2332F_EX", "PD2332F_EX", "holi", "qcom", "UP1A.231005.007", "PD2332F_EX_A_14.0.9.4", "2024-07-01"},      // Vivo T3x 5G
            {"iQOO", "vivo", "I2218", "PD2243F_EX", "PD2243F_EX", "kalama", "qcom", "UP1A.231005.007", "PD2243F_EX_A_14.0.10.4", "2024-08-01"},   // iQOO Neo 7 Pro
            {"iQOO", "vivo", "I2304", "PD2338F_EX", "PD2338F_EX", "kalama", "qcom", "UP1A.231005.007", "PD2338F_EX_A_14.0.11.2", "2024-08-01"},   // iQOO Neo 9 Pro
            {"iQOO", "vivo", "I2301", "PD2309F_EX", "PD2309F_EX", "pineapple", "qcom", "UP1A.231005.007", "PD2309F_EX_A_14.0.13.5", "2024-09-01"},// iQOO 12 5G
            {"iQOO", "vivo", "I2303", "PD2352F_EX", "PD2352F_EX", "mt6886", "mt6886", "UP1A.231005.007", "PD2352F_EX_A_14.0.10.1", "2024-08-01"},   // iQOO Z9 5G

            // Motorola, Nothing & Pixel (Indian Retail Variants)
            {"motorola", "motorola", "XT2403-1", "eqs", "eqs_g", "crow", "qcom", "U2UMS34.27-38-1", "38-1", "2024-08-01"},                         // Moto Edge 50 Pro
            {"motorola", "motorola", "XT2429-2", "cusco", "cusco_g", "parrot", "qcom", "U1UUS34.23-15", "23-15", "2024-07-01"},                   // Moto Edge 50 Fusion
            {"motorola", "motorola", "XT2431-3", "malmo", "malmo_g", "holi", "qcom", "U1UOS34.74-14", "74-14", "2024-07-01"},                     // Moto G85 5G
            {"Nothing", "Nothing", "A065", "Pong", "PongIND", "taro", "qcom", "UP1A.231005.007", "2408281910", "2024-08-01"},                     // Nothing Phone (2)
            {"Nothing", "Nothing", "A142", "Pacman", "PacmanIND", "mt6886", "mt6886", "UP1A.231005.007", "2408211520", "2024-08-01"},             // Nothing Phone (2a)
            {"google", "Google", "Pixel 7", "panther", "panther", "panther", "panther", "AP2A.240905.003", "12231197", "2024-09-05"},              // Google Pixel 7
            {"google", "Google", "Pixel 7a", "lynx", "lynx", "lynx", "lynx", "AP2A.240905.003", "12231197", "2024-09-05"},
            {"samsung", "samsung", "SM-G991B", "o1s", "o1sxxx", "exynos2100", "exynos2100", "UP1A.231005.007", "G991BXXS9DXD1", "2024-07-01"},
            {"OnePlus", "OnePlus", "CPH2449", "OP594DL1", "CPH2449", "kalama", "qcom", "UKQ1.230924.001", "CPH2449_14.0.0.700", "2024-08-05"},
            {"Xiaomi", "Xiaomi", "2201123G", "cupid", "cupid", "taro", "qcom", "UKQ1.230804.001", "V816.0.3.0.ULCMIXM", "2024-07-01"},
            {"Redmi", "Xiaomi", "23021RAAEG", "sapphire", "sapphire_global", "holi", "qcom", "UKQ1.230804.001", "V816.0.5.0.UMRMIXM", "2024-07-01"},
            {"motorola", "motorola", "moto g84 5G", "bangkk", "bangkk_retail", "holi", "qcom", "U1TDS34.82-12-7", "7bc27", "2024-06-01"},
            {"Nokia", "HMD Global", "Nokia G42 5G", "RHO_sprout", "RHO_00WW", "holi", "qcom", "U1TOS34.37-10-2", "2f1a9", "2024-05-05"},
    };

        private static final String[] SSID_PREFIXES = {
            "TP-Link", "NETGEAR", "Linksys", "ASUS", "DIRECT", "HomeWiFi", "Tenda", "dlink"
    };

    // ADD THIS NEW ARRAY RIGHT HERE:
    private static final String[] NAMES = {
            "aarav", "rohan", "vikram", "rahul", "amit", "ankit", "aditya", "karan",
            "siddharth", "varun", "nikhil", "sahil", "deepak", "manish", "suresh", "rajesh",
            "priya", "neha", "pooja", "anjali", "kavita", "sneha", "divya", "shruti",
            "nishant", "tushar", "gaurav", "abhishek", "mayank", "vivek", "harsh", "yash"
    };

    /**
     * A new value for {@code field}, together with the fields that are only believable when they
     * change with it (operator code/name/country, device brand/manufacturer/model, and the
     * timezone/region/position that belong to the operator's country).
     *
     * @param operatorCode the MCC+MNC currently in use, so SIM and location values stay consistent
     *                     with it; may be empty
     */
    static Map<Field, String> linked(Field field, String operatorCode) {
        Map<Field, String> values = new EnumMap<>(Field.class);
        switch (field) {
            case SIM_OPERATOR:
            case SIM_OPERATOR_NAME:
            case SIM_COUNTRY:
                putOperator(values, pick(OPERATORS));
                break;
            case BRAND:
            case MANUFACTURER:
            case MODEL:
            case DEVICE:
            case PRODUCT:
            case BOARD:
            case HARDWARE:
            case BOOTLOADER:
            case BUILD_ID:
            case BUILD_INCREMENTAL:
            case SECURITY_PATCH:
            case FINGERPRINT:
                putDevice(values, pick(DEVICES));
                break;
            case TIMEZONE:
            case REGION:
            case LATITUDE:
            case LONGITUDE: {
                String[] op = find(operatorCode);
                putLocation(values, op != null ? op : pick(OPERATORS));
                break;
            }
            default:
                values.put(field, single(field, operatorCode));
        }
        return values;
    }

    /**
     * Random values for every randomisable field, with the SIM, timezone, region and GPS position
     * all belonging to the same operator. Configuration fields ({@link Field#randomizable} false)
     * are left untouched.
     */
    static Map<Field, String> all() {
        String[] op = pick(OPERATORS);
        Map<Field, String> values = new EnumMap<>(Field.class);
        putOperator(values, op);
        putDevice(values, pick(DEVICES));
        for (Field field : Field.values()) {
            if (field.randomizable && !values.containsKey(field)) {
                values.put(field, single(field, op[0]));
            }
        }
        return values;
    }

    private static void putOperator(Map<Field, String> values, String[] op) {
        values.put(Field.SIM_OPERATOR, op[0]);
        values.put(Field.SIM_OPERATOR_NAME, op[1]);
        values.put(Field.SIM_COUNTRY, op[2]);
        // A new carrier moves the device to a new country, so the clock and position follow it.
        // The reverse is not true: picking a timezone leaves the SIM alone.
        putLocation(values, op);
    }

    private static void putLocation(Map<Field, String> values, String[] op) {
        values.put(Field.TIMEZONE, op[4]);
        values.put(Field.REGION, op[2].toUpperCase(Locale.ROOT));
        // Jitter the city centre by up to ~5km so repeated randomising is not a fixed landmark.
        values.put(Field.LATITUDE, jitter(op[5]));
        values.put(Field.LONGITUDE, jitter(op[6]));
    }

    private static String jitter(String degrees) {
        double value = Double.parseDouble(degrees) + (RANDOM.nextDouble() - 0.5) * 0.1;
        return String.format(Locale.ROOT, "%.4f", value);
    }

    private static void putDevice(Map<Field, String> values, String[] device) {
        values.put(Field.BRAND, device[0]);
        values.put(Field.MANUFACTURER, device[1]);
        values.put(Field.MODEL, device[2]);
        values.put(Field.DEVICE, device[3]);
        values.put(Field.PRODUCT, device[4]);
        values.put(Field.BOARD, device[5]);
        values.put(Field.HARDWARE, device[6]);
        values.put(Field.BUILD_ID, device[7]);
        values.put(Field.BUILD_INCREMENTAL, device[8]);
        values.put(Field.SECURITY_PATCH, device[9]);
        values.put(Field.BOOTLOADER, "unknown");
        values.put(Field.FINGERPRINT, fingerprint(device));
    }

    /**
     * The canonical {@code brand/product/device:release/id/incremental:type/tags} form.
     *
     * <p>The release comes from the running device rather than the table: the OS version is not
     * spoofed, so claiming one here would contradict {@code Build.VERSION.RELEASE} and SDK_INT.
     */
    private static String fingerprint(String[] device) {
        return device[0] + "/" + device[4] + "/" + device[3] + ":" + Build.VERSION.RELEASE
                + "/" + device[7] + "/" + device[8] + ":user/release-keys";
    }

    private static String single(Field field, String operatorCode) {
        switch (field) {
            case IMEI:
                return withLuhn("35" + chars(DIGITS, 12));
            case HARDWARE_ID:
                return chars(SERIAL_CHARS, 12);
            case WIFI_MAC:
            case BSSID:
                return mac();
            case BT_MAC:
                return mac().toUpperCase(Locale.ROOT);
            case SSID:
                return pick(SSID_PREFIXES) + "_" + chars(HEX, 4).toUpperCase(Locale.ROOT);
            case ANDROID_ID:
                return chars(HEX, 16);
            case ADVERTISING_ID:
                return UUID.randomUUID().toString();
            case SIM_SERIAL:
                return withLuhn("89" + chars(DIGITS, 16));
            case SUB_ID: {
                String code = Field.SIM_OPERATOR.isValid(operatorCode) ? operatorCode : pick(OPERATORS)[0];
                return code + chars(DIGITS, 15 - code.length());
            }
            case MOBILE_NO: {
                String[] op = find(operatorCode);
                if (op == null) {
                    op = pick(OPERATORS);
                }
                return "+" + op[3] + (2 + RANDOM.nextInt(8)) + chars(DIGITS, 9);
            }
            case MEDIA_DRM:
                return chars(HEX, 64);
            case TIMEZONE:
            case REGION:
            case LATITUDE:
            case LONGITUDE: {
                Map<Field, String> location = new EnumMap<>(Field.class);
                String[] op = find(operatorCode);
                putLocation(location, op != null ? op : pick(OPERATORS));
                return location.get(field);
            }
            case DEFAULT_KEYBOARD_ID:
                return "com.google.android.inputmethod.latin/.LatinIME";
            case HIDDEN_KEYBOARDS:
                return "com.baidu.input,com.sohu.inputmethod.sogou";
                        case HIDDEN_APPS:
                return "com.topjohnwu.magisk,org.meowcat.edxp.manager";
            case VIRTUAL_GMAIL:
                // REPLACE OLD LINE WITH THIS:
                return pick(NAMES) + chars(DIGITS, 4 + RANDOM.nextInt(3)) + "@gmail.com";
            case PROXY_HOST:
                return "192.168.1." + (10 + RANDOM.nextInt(200));
            case PROXY_TYPE:
                return "HTTP";
            default:
                throw new IllegalArgumentException(field.name());
        }
    }

    private static <T> T pick(T[] items) {
        return items[RANDOM.nextInt(items.length)];
    }

    private static String[] find(String operatorCode) {
        for (String[] op : OPERATORS) {
            if (op[0].equals(operatorCode)) {
                return op;
            }
        }
        return null;
    }

    private static String chars(String alphabet, int count) {
        StringBuilder sb = new StringBuilder(count);
        for (int i = 0; i < count; i++) {
            sb.append(alphabet.charAt(RANDOM.nextInt(alphabet.length())));
        }
        return sb.toString();
    }

    private static String mac() {
        byte[] bytes = new byte[6];
        RANDOM.nextBytes(bytes);
        // unicast, globally administered - looks like a real vendor address
        bytes[0] &= (byte) 0xFC;
        StringBuilder sb = new StringBuilder(17);
        for (int i = 0; i < bytes.length; i++) {
            if (i > 0) {
                sb.append(':');
            }
            sb.append(String.format(Locale.ROOT, "%02x", bytes[i] & 0xFF));
        }
        return sb.toString();
    }

    private static String withLuhn(String body) {
        int sum = 0;
        boolean dbl = true;
        for (int i = body.length() - 1; i >= 0; i--) {
            int d = body.charAt(i) - '0';
            if (dbl) {
                d *= 2;
                if (d > 9) {
                    d -= 9;
                }
            }
            sum += d;
            dbl = !dbl;
        }
        return body + ((10 - sum % 10) % 10);
    }
}
