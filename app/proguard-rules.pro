# DNSAnalyzer ProGuard Rules

# Keep application entry point
-keep class com.reza4280.dnsanalyzer.MainActivity {
    *;
}

# Keep DNS result model
-keep class com.reza4280.dnsanalyzer.MainActivity$DnsResult {
    *;
}
