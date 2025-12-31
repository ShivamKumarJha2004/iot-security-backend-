const Device = require('../models/Device');

// Get all devices
const getAllDevices = async (req, res) => {
    try {
        const devices = await Device.find().sort({ lastSeen: -1 });
        res.json({
            success: true,
            count: devices.length,
            data: devices
        });
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
};

// Get single device
const getDevice = async (req, res) => {
    try {
        const device = await Device.findOne({ deviceId: req.params.id });
        if (!device) {
            return res.status(404).json({
                success: false,
                error: 'Device not found'
            });
        }
        res.json({
            success: true,
            data: device
        });
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
};

// Register or update device
const registerDevice = async (req, res) => {
    try {
        const { deviceId, name, type, ipAddress, metrics } = req.body;

        let device = await Device.findOne({ deviceId });

        if (device) {
            // Update existing device
            device.lastSeen = new Date();
            device.status = 'online';
            if (metrics) device.metrics = metrics;
            if (ipAddress) device.ipAddress = ipAddress;
            await device.save();
        } else {
            // Create new device
            device = await Device.create({
                deviceId,
                name: name || deviceId,
                type: type || 'other',
                ipAddress,
                status: 'online',
                lastSeen: new Date()
            });
        }

        res.status(201).json({
            success: true,
            data: device
        });
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
};

// Update device status
const updateDeviceStatus = async (req, res) => {
    try {
        const { status, securityScore } = req.body;

        const device = await Device.findOneAndUpdate(
            { deviceId: req.params.id },
            {
                status,
                securityScore,
                lastSeen: new Date()
            },
            { new: true }
        );

        if (!device) {
            return res.status(404).json({
                success: false,
                error: 'Device not found'
            });
        }

        res.json({
            success: true,
            data: device
        });
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
};

// Delete device
const deleteDevice = async (req, res) => {
    try {
        const device = await Device.findOneAndDelete({ deviceId: req.params.id });

        if (!device) {
            return res.status(404).json({
                success: false,
                error: 'Device not found'
            });
        }

        res.json({
            success: true,
            message: 'Device deleted successfully'
        });
    } catch (error) {
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
};

module.exports = {
    getAllDevices,
    getDevice,
    registerDevice,
    updateDeviceStatus,
    deleteDevice
};
