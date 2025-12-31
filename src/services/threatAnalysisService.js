// Threat Analysis Service - AI Logic for detecting attacks
const THRESHOLDS = {
    FAILED_LOGINS: 5,
    CPU_SPIKE: 90,
    MEMORY_SPIKE: 85,
    SUSPICIOUS_PORTS: [4444, 5555, 6666, 31337, 12345], // Common backdoor ports
    NETWORK_CONNECTIONS: 100
};

/**
 * Analyze incoming IoT data for threats
 * @param {Object} data - Device metrics data
 * @returns {Object} - Analysis result
 */
function analyzeThreats(data) {
    const result = {
        isAttack: false,
        attackType: 'none',
        severity: 'none',
        confidence: 0,
        recommendation: 'System operating normally',
        indicators: []
    };

    // Check for Brute Force Attack
    if (data.failed_logins && data.failed_logins > THRESHOLDS.FAILED_LOGINS) {
        result.isAttack = true;
        result.attackType = 'brute_force';
        result.severity = data.failed_logins > 10 ? 'critical' : 'high';
        result.confidence = Math.min(95, 50 + (data.failed_logins * 5));
        result.recommendation = 'Block source IP and enable account lockout';
        result.indicators.push(`${data.failed_logins} failed login attempts detected`);
    }

    // Check for Port Scan / Suspicious Ports
    if (data.unknown_port || data.open_ports) {
        const suspiciousPorts = [];

        if (data.unknown_port && THRESHOLDS.SUSPICIOUS_PORTS.includes(data.unknown_port)) {
            suspiciousPorts.push(data.unknown_port);
        }

        if (data.open_ports && Array.isArray(data.open_ports)) {
            data.open_ports.forEach(port => {
                if (THRESHOLDS.SUSPICIOUS_PORTS.includes(port)) {
                    suspiciousPorts.push(port);
                }
            });
        }

        if (suspiciousPorts.length > 0) {
            result.isAttack = true;
            result.attackType = 'port_scan';
            result.severity = suspiciousPorts.length > 2 ? 'high' : 'medium';
            result.confidence = 70 + (suspiciousPorts.length * 10);
            result.recommendation = 'Close suspicious ports and enable firewall rules';
            result.indicators.push(`Suspicious ports detected: ${suspiciousPorts.join(', ')}`);
        }
    }

    // Check for DDoS indicators
    // STRICTER CHECK: Requires BOTH high CPU AND high network connections
    const isCpuSpike = data.cpu && data.cpu > 98; // Increased threshold
    const isHighNetwork = data.network_connections && data.network_connections > THRESHOLDS.NETWORK_CONNECTIONS;

    if (isCpuSpike && isHighNetwork) {
        if (!result.isAttack || result.severity !== 'critical') {
            result.isAttack = true;
            result.attackType = 'ddos';
            result.severity = data.cpu > 99 ? 'critical' : 'high';
            result.confidence = 75 + ((data.cpu || 0) / 4);
            result.recommendation = 'Enable rate limiting and monitor traffic patterns';

            result.indicators.push(`CPU spike: ${data.cpu}%`);
            result.indicators.push(`High network connections: ${data.network_connections}`);
        }
    }

    // Check for suspicious processes (malware)
    if (data.suspicious_process || data.unknown_process) {
        const processName = data.suspicious_process || data.unknown_process;
        result.isAttack = true;
        result.attackType = 'malware';
        result.severity = 'critical';
        result.confidence = 80;
        result.recommendation = 'Kill suspicious process and run malware scan';
        result.indicators.push(`Suspicious process detected: ${processName}`);
    }

    return result;
}

/**
 * Determine the threat level from metrics
 * @param {Object} data - Device metrics
 * @returns {String} - Threat level
 */
function getThreatLevel(data) {
    const analysis = analyzeThreats(data);

    if (!analysis.isAttack) return 'none';

    if (analysis.severity === 'critical') return 'critical';
    if (analysis.severity === 'high') return 'high';
    if (analysis.severity === 'medium') return 'medium';

    return 'low';
}

/**
 * Get recommended action based on attack type
 * @param {String} attackType - Type of detected attack
 * @returns {String} - Recommended action
 */
function getRecommendedAction(attackType) {
    const actions = {
        brute_force: 'blocked_ip',
        port_scan: 'closed_port',
        ddos: 'rate_limited',
        malware: 'killed_process',
        data_exfil: 'blocked_ip',
        unknown: 'notified'
    };

    return actions[attackType] || 'notified';
}

module.exports = {
    analyzeThreats,
    getThreatLevel,
    getRecommendedAction,
    THRESHOLDS
};
