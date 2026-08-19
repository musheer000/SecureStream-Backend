package com.securestream.intelligence;

import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.Map;

@Service
public class GeoIpService {

    public static class GeoLocation {
        public String countryCode;
        public String countryName;
        public double lat;
        public double lng;

        public GeoLocation(String code, String name, double lat, double lng) {
            this.countryCode = code;
            this.countryName = name;
            this.lat = lat;
            this.lng = lng;
        }
    }

    private final Map<Integer, GeoLocation> regions = new HashMap<>();

    public GeoIpService() {
        // Deterministic mock mapping to major global regions for realistic visualization
        regions.put(0, new GeoLocation("CN", "China", 35.8617, 104.1954));
        regions.put(1, new GeoLocation("RU", "Russia", 61.5240, 105.3188));
        regions.put(2, new GeoLocation("US", "United States", 37.0902, -95.7129));
        regions.put(3, new GeoLocation("BR", "Brazil", -14.2350, -51.9253));
        regions.put(4, new GeoLocation("DE", "Germany", 51.1657, 10.4515));
        regions.put(5, new GeoLocation("IN", "India", 20.5937, 78.9629));
        regions.put(6, new GeoLocation("KP", "North Korea", 40.3399, 127.5101));
        regions.put(7, new GeoLocation("IR", "Iran", 32.4279, 53.6880));
        regions.put(8, new GeoLocation("NG", "Nigeria", 9.0820, 8.6753));
        regions.put(9, new GeoLocation("RO", "Romania", 45.9432, 24.9668));
    }

    public GeoLocation resolveIp(String ipAddress) {
        if (ipAddress == null) return regions.get(2); // Default US
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            byte[] hash = md.digest(ipAddress.getBytes(StandardCharsets.UTF_8));
            int val = (hash[0] & 0xFF) % regions.size();
            
            GeoLocation base = regions.get(val);
            // Add a tiny bit of deterministic jitter so dots don't exactly overlap on the map
            double jitterLat = ((hash[1] & 0xFF) - 128) / 100.0;
            double jitterLng = ((hash[2] & 0xFF) - 128) / 100.0;
            
            return new GeoLocation(base.countryCode, base.countryName, base.lat + jitterLat, base.lng + jitterLng);
        } catch (NoSuchAlgorithmException e) {
            return regions.get(2);
        }
    }
}
