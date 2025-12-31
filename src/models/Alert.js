const mongoose = require('mongoose');

const alertSchema = new mongoose.Schema({
    deviceId: {
        type: String,
        required: true
    },
    deviceName: {
        type: String,
        required: true
    },
    alertType: {
        type: String,
        enum: ['brute_force', 'port_scan', 'ddos', 'malware', 'data_exfil', 'unknown'],
        required: true
    },
    severity: {
        type: String,
        enum: ['low', 'medium', 'high', 'critical'],
        required: true
    },
    title: {
        type: String,
        required: true
    },
    description: {
        type: String,
        required: true
    },
    sourceIp: {
        type: String
    },
    targetPort: {
        type: Number
    },
    indicators: {
        failedLogins: { type: Number, default: 0 },
        suspiciousPorts: [{ type: Number }],
        cpuSpike: { type: Number },
        processName: { type: String }
    },
    actionTaken: {
        type: String,
        enum: ['none', 'blocked_ip', 'closed_port', 'rate_limited', 'killed_process', 'notified'],
        default: 'none'
    },
    status: {
        type: String,
        enum: ['active', 'investigating', 'resolved', 'false_positive'],
        default: 'active'
    },
    resolvedAt: {
        type: Date
    },
    resolvedBy: {
        type: String
    }
}, {
    timestamps: true
});

module.exports = mongoose.model('Alert', alertSchema);
