const SecurityLog = require('../models/SecurityLog');
const Device = require('../models/Device');
const Alert = require('../models/Alert');
const { analyzeThreats, getThreatLevel } = require('../services/threatAnalysisService');

// Receive n8n webhook response (agentic AI response)
const receiveN8nResponse = async (req, res) => {
    try {
        const n8nData = req.body;
        const deviceId = n8nData.device || n8nData.deviceId || 'unknown';
        
        // Extract agentic response data
        const isAttack = n8nData.isAttack === true || n8nData.isAttack === 'true';
        const attackType = n8nData.attack_type || n8nData.attackType || 'none';
        const severity = n8nData.severity || 'none';
        const recommendation = n8nData.recommendation || 'System operating normally';
        const action = n8nData.action_taken || n8nData.action || 'none';
        const status = n8nData.status || (isAttack ? 'Blocked' : 'Normal');
        
        // Store agentic response log
        const agenticLog = await SecurityLog.create({
            deviceId,
            deviceName: n8nData.device_name || deviceId,
            eventType: 'agent_action',
            threatLevel: severity !== 'none' ? severity : 'none',
            agenticResponse: {
                isAttack,
                attackType,
                severity,
                confidence: n8nData.confidence || (isAttack ? 90 : 0),
                recommendation,
                action,
                status,
                timestamp: new Date()
            },
            aiAnalysis: {
                isAnomaly: isAttack,
                confidence: n8nData.confidence || (isAttack ? 90 : 0),
                recommendation
            },
            rawPayload: n8nData
        });

        // If attack detected, create alert
        let alert = null;
        if (isAttack) {
            alert = await Alert.create({
                deviceId,
                deviceName: n8nData.device_name || deviceId,
                alertType: attackType !== 'none' ? attackType : 'unknown',
                severity: severity !== 'none' ? severity : 'high',
                title: `Agentic AI: ${attackType !== 'none' ? attackType.replace('_', ' ').toUpperCase() : 'Threat'} Detected`,
                description: recommendation,
                indicators: {
                    failedLogins: n8nData.failed_logins || 0,
                    suspiciousPorts: n8nData.open_ports || [],
                    cpuSpike: n8nData.cpu,
                    processName: n8nData.suspicious_process
                },
                actionTaken: action !== 'none' ? action : 'notified'
            });

            // Emit real-time events
            if (req.io) {
                req.io.emit('newAlert', alert);
                req.io.emit('agenticResponse', {
                    device: deviceId,
                    isAttack: true,
                    attackType,
                    severity,
                    recommendation,
                    action,
                    logId: agenticLog._id
                });
            }
        } else {
            // Emit normal response
            if (req.io) {
                req.io.emit('agenticResponse', {
                    device: deviceId,
                    isAttack: false,
                    status: 'Normal',
                    message: 'No threats detected',
                    logId: agenticLog._id
                });
            }
        }

        // Emit log update
        if (req.io) {
            req.io.emit('newLog', agenticLog);
        }

        res.status(201).json({
            success: true,
            message: isAttack ? 'Attack detected and logged' : 'Response logged',
            logId: agenticLog._id,
            alertId: alert ? alert._id : null,
            agenticResponse: {
                isAttack,
                attackType,
                severity,
                recommendation,
                action
            }
        });
    } catch (error) {
        console.error('Error processing n8n response:', error);
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
};

// Receive IoT data (main endpoint for n8n and Python agent)
const receiveIoTData = async (req, res) => {
    try {
        const data = req.body;
        const deviceId = data.device || data.deviceId || 'unknown';

        let analysis;

        // Call n8n Webhook for AI Analysis
        if (process.env.N8N_WEBHOOK_URL) {
            try {
                const response = await fetch(process.env.N8N_WEBHOOK_URL, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(data)
                });
                console.log(response);

                if (response.ok) {
                    const n8nResult = await response.json();
                    // n8n workflow returns data with 'analysis' property based on the workflow file I read
                    // The last node 'Normal Traffic' or 'Action Taken' etc returns the analysis fields directly or nested?
                    // Looking at the workflow, the last nodes are Set nodes.
                    // 'Action Taken' sets: device, attack_type, severity, action_taken, status, recommendation, isAttack.
                    // 'Normal Traffic' sets: device, status, message, isAttack.
                    // The webhook node has "responseMode": "lastNode". So we get the output of the last executed node.

                    // Map n8n output to our analysis format
                    analysis = {
                        isAttack: n8nResult.isAttack,
                        attackType: n8nResult.attack_type || 'none',
                        severity: n8nResult.severity || 'none',
                        confidence: n8nResult.confidence || (n8nResult.isAttack ? 90 : 0), // Workflow might not return confidence in final node, check workflow.
                        // Wait, 'Action Taken' node uses $json.analysis.severity etc. referring to PREVIOUS node 'AI Threat Analysis'.
                        // But the 'Action Taken' node itself OUTPUTS flattened fields like 'severity', 'recommendation'.
                        recommendation: n8nResult.recommendation || 'System operating normally',
                        indicators: n8nResult.message ? [n8nResult.message] : [],
                        actionTaken: n8nResult.action_taken
                    };

                    // Access internal analysis if passed through (it might not be in the final set node unless mapped)
                    // The 'AI Threat Analysis' Code node returns a complex object with 'analysis' property.
                    // But the final nodes are 'Set' nodes which create a new JSON. 
                    // Let's rely on the fields we saw in the Set nodes: attack_type, severity, etc.
                }
            } catch (n8nError) {
                console.error('Error calling n8n:', n8nError);
                // Fallback to local analysis if n8n fails
            }
        }

        // If n8n failed or not configured, use local analysis
        if (!analysis) {
            analysis = analyzeThreats(data);
        }

        const threatLevel = analysis.severity || getThreatLevel(data);

        // Create security log
        const log = await SecurityLog.create({
            deviceId,
            deviceName: data.device_name || deviceId,
            eventType: 'system_metric',
            data: {
                cpu: data.cpu,
                memory: data.memory,
                failedLogins: data.failed_logins,
                openPorts: data.open_ports || (data.unknown_port ? [data.unknown_port] : []),
                suspiciousProcess: data.suspicious_process,
                networkConnections: data.network_connections
            },
            threatLevel,
            aiAnalysis: {
                isAnomaly: analysis.isAttack,
                confidence: analysis.confidence || 0,
                recommendation: analysis.recommendation
            },
            rawPayload: data
        });

        // Update device status
        await Device.findOneAndUpdate(
            { deviceId },
            {
                $set: {
                    status: analysis.isAttack ? 'warning' : 'online',
                    lastSeen: new Date(),
                    'metrics.cpu': data.cpu || 0,
                    'metrics.memory': data.memory || 0
                },
                $setOnInsert: {
                    name: data.device_name || deviceId,
                    type: 'laptop'
                }
            },
            { upsert: true, new: true }
        );

        // Create alert if attack detected
        let alert = null;
        if (analysis.isAttack) {
            alert = await Alert.create({
                deviceId,
                deviceName: data.device_name || deviceId,
                alertType: analysis.attackType || 'unknown',
                severity: analysis.severity || 'medium',
                title: `${(analysis.attackType || 'Anomaly').replace('_', ' ').toUpperCase()} Detected`,
                description: analysis.recommendation || 'Potential security threat detected', // n8n doesn't return list of indicators in final node
                indicators: {
                    failedLogins: data.failed_logins,
                    suspiciousPorts: data.open_ports || (data.unknown_port ? [data.unknown_port] : []),
                    cpuSpike: data.cpu,
                    processName: data.suspicious_process
                },
                actionTaken: analysis.actionTaken || 'notified'
            });

            // Emit real-time alert
            if (req.io) {
                req.io.emit('newAlert', alert);
                req.io.emit('threatDetected', { device: deviceId, analysis });
            }
        }

        // Emit real-time log update
        if (req.io) {
            req.io.emit('newLog', log);
        }

        res.status(201).json({
            success: true,
            analysis,
            logId: log._id,
            alertId: alert ? alert._id : null
        });
    } catch (error) {
        console.error('Error processing IoT data:', error);
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
};

// Get all logs
const getAllLogs = async (req, res) => {
    try {
        const { deviceId, threatLevel, limit = 100 } = req.query;

        const filter = {};
        if (deviceId) filter.deviceId = deviceId;
        if (threatLevel) filter.threatLevel = threatLevel;

        const logs = await SecurityLog.find(filter)
            .sort({ createdAt: -1 })
            .limit(parseInt(limit));

        res.json({
            success: true,
            count: logs.length,
            data: logs
        });
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
};

// Get analytics data
const getAnalytics = async (req, res) => {
    try {
        const timeRange = req.query.range || '24h';
        const hoursBack = timeRange === '7d' ? 168 : timeRange === '30d' ? 720 : 24;
        const startDate = new Date(Date.now() - hoursBack * 60 * 60 * 1000);

        const [threatStats, deviceStats, timelineData] = await Promise.all([
            // Threat statistics
            SecurityLog.aggregate([
                { $match: { createdAt: { $gte: startDate } } },
                {
                    $group: {
                        _id: '$threatLevel',
                        count: { $sum: 1 }
                    }
                }
            ]),

            // Device statistics
            Device.aggregate([
                {
                    $group: {
                        _id: '$status',
                        count: { $sum: 1 }
                    }
                }
            ]),

            // Timeline data (hourly)
            SecurityLog.aggregate([
                { $match: { createdAt: { $gte: startDate } } },
                {
                    $group: {
                        _id: {
                            $dateToString: { format: '%Y-%m-%d %H:00', date: '$createdAt' }
                        },
                        events: { $sum: 1 },
                        threats: {
                            $sum: {
                                $cond: [{ $ne: ['$threatLevel', 'none'] }, 1, 0]
                            }
                        }
                    }
                },
                { $sort: { _id: 1 } }
            ])
        ]);

        res.json({
            success: true,
            data: {
                threatStats,
                deviceStats,
                timelineData
            }
        });
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
};

module.exports = {
    receiveIoTData,
    receiveN8nResponse,
    getAllLogs,
    getAnalytics
};
