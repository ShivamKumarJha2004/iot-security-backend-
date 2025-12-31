const Alert = require('../models/Alert');
const { getRecommendedAction } = require('../services/threatAnalysisService');

// Get all alerts
const getAllAlerts = async (req, res) => {
    try {
        const { status, severity, limit = 50 } = req.query;

        const filter = {};
        if (status) filter.status = status;
        if (severity) filter.severity = severity;

        const alerts = await Alert.find(filter)
            .sort({ createdAt: -1 })
            .limit(parseInt(limit));

        res.json({
            success: true,
            count: alerts.length,
            data: alerts
        });
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
};

// Get alerts by device
const getAlertsByDevice = async (req, res) => {
    try {
        const alerts = await Alert.find({ deviceId: req.params.deviceId })
            .sort({ createdAt: -1 });

        res.json({
            success: true,
            count: alerts.length,
            data: alerts
        });
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
};

// Create new alert (called by n8n or threat detection)
const createAlert = async (req, res) => {
    try {
        const {
            deviceId,
            deviceName,
            alertType,
            severity,
            title,
            description,
            sourceIp,
            targetPort,
            indicators
        } = req.body;

        // Determine action to take
        const actionTaken = getRecommendedAction(alertType);

        const alert = await Alert.create({
            deviceId,
            deviceName: deviceName || deviceId,
            alertType,
            severity,
            title,
            description,
            sourceIp,
            targetPort,
            indicators,
            actionTaken
        });

        // Emit real-time event (will be handled by socket.io in app.js)
        if (req.io) {
            req.io.emit('newAlert', alert);
        }

        res.status(201).json({
            success: true,
            data: alert
        });
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
};

// Update alert status
const updateAlertStatus = async (req, res) => {
    try {
        const { status, resolvedBy } = req.body;

        const updateData = { status };
        if (status === 'resolved') {
            updateData.resolvedAt = new Date();
            updateData.resolvedBy = resolvedBy || 'System';
        }

        const alert = await Alert.findByIdAndUpdate(
            req.params.id,
            updateData,
            { new: true }
        );

        if (!alert) {
            return res.status(404).json({
                success: false,
                error: 'Alert not found'
            });
        }

        // Emit real-time event
        if (req.io) {
            req.io.emit('alertUpdated', alert);
        }

        res.json({
            success: true,
            data: alert
        });
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
};

// Get alert statistics
const getAlertStats = async (req, res) => {
    try {
        const stats = await Alert.aggregate([
            {
                $facet: {
                    bySeverity: [
                        { $group: { _id: '$severity', count: { $sum: 1 } } }
                    ],
                    byType: [
                        { $group: { _id: '$alertType', count: { $sum: 1 } } }
                    ],
                    byStatus: [
                        { $group: { _id: '$status', count: { $sum: 1 } } }
                    ],
                    total: [
                        { $count: 'count' }
                    ],
                    last24Hours: [
                        {
                            $match: {
                                createdAt: { $gte: new Date(Date.now() - 24 * 60 * 60 * 1000) }
                            }
                        },
                        { $count: 'count' }
                    ]
                }
            }
        ]);

        res.json({
            success: true,
            data: stats[0]
        });
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
};

module.exports = {
    getAllAlerts,
    getAlertsByDevice,
    createAlert,
    updateAlertStatus,
    getAlertStats
};
