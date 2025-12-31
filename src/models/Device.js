const mongoose = require('mongoose');

const deviceSchema = new mongoose.Schema({
    deviceId: {
        type: String,
        required: true,
        unique: true
    },
    name: {
        type: String,
        required: true
    },
    type: {
        type: String,
        enum: ['laptop', 'smart-light', 'camera', 'thermostat', 'router', 'other'],
        default: 'other'
    },
    status: {
        type: String,
        enum: ['online', 'offline', 'warning', 'critical'],
        default: 'offline'
    },
    ipAddress: {
        type: String
    },
    lastSeen: {
        type: Date,
        default: Date.now
    },
    metrics: {
        cpu: { type: Number, default: 0 },
        memory: { type: Number, default: 0 },
        networkIn: { type: Number, default: 0 },
        networkOut: { type: Number, default: 0 }
    },
    securityScore: {
        type: Number,
        min: 0,
        max: 100,
        default: 100
    }
}, {
    timestamps: true
});

module.exports = mongoose.model('Device', deviceSchema);
