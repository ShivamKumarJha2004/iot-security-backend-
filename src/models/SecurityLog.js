const mongoose = require('mongoose');

const securityLogSchema = new mongoose.Schema({
    deviceId: {
        type: String,
        required: true
    },
    deviceName: {
        type: String,
        required: true
    },
    eventType: {
        type: String,
        enum: ['login_success', 'login_failed', 'port_access', 'process_start', 'network_activity', 'system_metric', 'agent_action'],
        required: true
    },
    data: {
        cpu: { type: Number },
        memory: { type: Number },
        failedLogins: { type: Number },
        openPorts: [{ type: Number }],
        suspiciousProcess: { type: String },
        networkConnections: { type: Number },
        sourceIp: { type: String },
        destinationIp: { type: String }
    },
    threatLevel: {
        type: String,
        enum: ['none', 'low', 'medium', 'high', 'critical'],
        default: 'none'
    },
    aiAnalysis: {
        isAnomaly: { type: Boolean, default: false },
        confidence: { type: Number, min: 0, max: 100 },
        recommendation: { type: String }
    },
    agenticResponse: {
        isAttack: { type: Boolean, default: false },
        attackType: { type: String },
        severity: { type: String },
        confidence: { type: Number, min: 0, max: 100 },
        recommendation: { type: String },
        action: { type: String },
        status: { type: String },
        timestamp: { type: Date }
    },
    rawPayload: {
        type: mongoose.Schema.Types.Mixed
    }
}, {
    timestamps: true
});

// Index for faster queries
securityLogSchema.index({ deviceId: 1, createdAt: -1 });
securityLogSchema.index({ threatLevel: 1, createdAt: -1 });

module.exports = mongoose.model('SecurityLog', securityLogSchema);
