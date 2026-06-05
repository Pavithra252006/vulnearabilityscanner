import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.net.URLConnection;
import java.util.ArrayList;
import java.util.List;

public class VulnerabilityScanner {

    // Configuration
    private static final String TARGET_HOST = "localhost"; // Change to target IP or domain
    private static final String TARGET_URL = "http://localhost"; // Change to target web URL
    private static final int TIMEOUT_MS = 1000; // 1 second timeout per port

    // Define standard ports to check
    private static final int[] PORTS_TO_SCAN = {21, 22, 23, 25, 53, 80, 110, 443, 8080};

    public static void main(String[] args) {
        System.out.println("==================================================");
        System.out.println("Starting Vulnerability Assessment...");
        System.out.println("Target Host: " + TARGET_HOST);
        System.out.println("Target URL: " + TARGET_URL);
        System.out.println("==================================================\n");

        // 1. Scan for open ports
        List<Integer> openPorts = scanPorts(TARGET_HOST, PORTS_TO_SCAN);

        // 2. Identify outdated/weak software via HTTP headers
        List<String> softwareFindings = checkSoftwareVersions(TARGET_URL);

        // 3. Generate Report
        generateReport(openPorts, softwareFindings);
    }

    /**
     * Feature 1: Scan for open ports or weak configurations
     */
    private static List<Integer> scanPorts(String host, int[] ports) {
        System.out.println("[*] Initiating Port Scan...");
        List<Integer> openPorts = new ArrayList<>();

        for (int port : ports) {
            try (Socket socket = new Socket()) {
                // Attempt to connect to the port
                socket.connect(new InetSocketAddress(host, port), TIMEOUT_MS);
                openPorts.add(port);
            } catch (Exception e) {
                // Port is closed or unreachable, proceed to next
            }
        }
        return openPorts;
    }

    /**
     * Feature 2: Identify outdated software versions (Banner Grabbing via HTTP)
     */
    private static List<String> checkSoftwareVersions(String targetUrl) {
        System.out.println("[*] Checking Software Versions via HTTP Headers...");
        List<String> findings = new ArrayList<>();

        try {
            URL url = new URL(targetUrl);
            URLConnection connection = url.openConnection();
            connection.setConnectTimeout(TIMEOUT_MS);
            connection.setReadTimeout(TIMEOUT_MS);

            // Extract the "Server" header which often leaks software versions
            String serverHeader = connection.getHeaderField("Server");

            if (serverHeader != null && !serverHeader.isEmpty()) {
                findings.add("Exposed Server Software: " + serverHeader);
                
                // Example logic to flag known outdated versions (e.g., old Apache or Tomcat)
                if (serverHeader.contains("Apache/2.2") || serverHeader.contains("Tomcat/7.0")) {
                    findings.add("CRITICAL: The detected software version is outdated and vulnerable to known exploits!");
                } else {
                    findings.add("Notice: Information disclosure found. Mask the 'Server' header to prevent banner grabbing.");
                }
            } else {
                findings.add("Secure Configuration: 'Server' header is hidden or stripped.");
            }

        } catch (Exception e) {
            findings.add("Error connecting to web application: " + e.getMessage());
        }

        return findings;
    }

    /**
     * Feature 3: Generate a simple vulnerability report
     */
    private static void generateReport(List<Integer> openPorts, List<String> softwareFindings) {
        System.out.println("\n==================================================");
        System.out.println("               VULNERABILITY REPORT               ");
        System.out.println("==================================================");

        // Network Scan Results
        System.out.println("\n[1] Network Port Status:");
        if (openPorts.isEmpty()) {
            System.out.println("    - No high-risk open ports detected from the scanned list.");
        } else {
            for (int port : openPorts) {
                System.out.println("    - ALERT: Port " + port + " is OPEN.");
                // Provide context for common risky ports
                if (port == 21) System.out.println("      Risk: FTP is unencrypted. Avoid using unless secured.");
                if (port == 23) System.out.println("      Risk: Telnet sends credentials in plaintext. High Risk!");
                if (port == 80) System.out.println("      Risk: HTTP traffic is unencrypted. Ensure TLS/HTTPS is configured.");
            }
        }

        // Software Analysis Results
        System.out.println("\n[2] Web Application Findings:");
        for (String finding : softwareFindings) {
            System.out.println("    - " + finding);
        }

        System.out.println("\n==================================================");
        System.out.println("End of Report. Review the recommendations above.");
        System.out.println("==================================================");
    }
}
