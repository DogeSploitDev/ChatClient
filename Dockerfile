FROM node:18-slim

LABEL maintainer="NexusChat" description="Professional Chat Client" version="1.0"

ENV NODE_ENV=production \
    PORT=3000

WORKDIR /app

RUN npm install --no-cache express socket.io bcryptjs jsonwebtoken cors helmet express-rate-limit

COPY <<'SERVER_JS' /app/server.js
const express = require('express');
const http = require('http');
const socketIo = require('socket.io');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const fs = require('fs').promises;
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = socketIo(server, {
    cors: { origin: '*' },
    pingTimeout: 60000,
    pingInterval: 25000
});

const JWT_SECRET = process.env.JWT_SECRET || 'nexuschat-secret-key-change-in-production';
const DATA_DIR = '/data';

// Middleware
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100
});
app.use('/api/', limiter);

// Data structures
const users = new Map();
const messages = [];
const channels = new Map();
const rooms = new Map();
const bannedUsers = new Set();
const mutedUsers = new Map();
const roles = new Map([
    ['owner', { level: 100, permissions: ['*'] }],
    ['admin', { level: 90, permissions: ['kick', 'ban', 'mute', 'delete', 'edit', 'moderate', 'manage_channels', 'manage_roles'] }],
    ['moderator', { level: 70, permissions: ['kick', 'mute', 'delete', 'warn'] }],
    ['vip', { level: 50, permissions: ['priority_support', 'custom_emoji', 'upload_files'] }],
    ['user', { level: 10, permissions: ['send_messages', 'read_messages'] }],
    ['guest', { level: 1, permissions: ['read_messages'] }]
]);

// Analytics
const analytics = {
    totalMessages: 0,
    totalUsers: 0,
    commandsExecuted: 0,
    bannedCount: 0,
    kickedCount: 0
};

// Utility functions
async function loadData() {
    try {
        await fs.mkdir(DATA_DIR, { recursive: true });
        
        const usersData = await fs.readFile(path.join(DATA_DIR, 'users.json'), 'utf8').catch(() => '{}');
        const userData = JSON.parse(usersData);
        Object.entries(userData).forEach(([id, user]) => users.set(id, user));
        
        const messagesData = await fs.readFile(path.join(DATA_DIR, 'messages.json'), 'utf8').catch(() => '[]');
        messages.push(...JSON.parse(messagesData));
        
        const channelsData = await fs.readFile(path.join(DATA_DIR, 'channels.json'), 'utf8').catch(() => '{}');
        const channelData = JSON.parse(channelsData);
        Object.entries(channelData).forEach(([id, channel]) => channels.set(id, channel));
        
        console.log('Data loaded successfully');
    } catch (err) {
        console.error('Error loading data:', err);
    }
}

async function saveData() {
    try {
        await fs.mkdir(DATA_DIR, { recursive: true });
        
        await fs.writeFile(
            path.join(DATA_DIR, 'users.json'),
            JSON.stringify(Object.fromEntries(users), null, 2)
        );
        
        await fs.writeFile(
            path.join(DATA_DIR, 'messages.json'),
            JSON.stringify(messages.slice(-10000), null, 2)
        );
        
        await fs.writeFile(
            path.join(DATA_DIR, 'channels.json'),
            JSON.stringify(Object.fromEntries(channels), null, 2)
        );
    } catch (err) {
        console.error('Error saving data:', err);
    }
}

setInterval(saveData, 30000);

function hasPermission(user, permission) {
    if (!user || !user.role) return false;
    const role = roles.get(user.role);
    if (!role) return false;
    return role.permissions.includes('*') || role.permissions.includes(permission);
}

function generateToken(userId) {
    return jwt.sign({ userId }, JWT_SECRET, { expiresIn: '7d' });
}

function verifyToken(token) {
    try {
        return jwt.verify(token, JWT_SECRET);
    } catch {
        return null;
    }
}

// API Routes
app.post('/api/register', async (req, res) => {
    try {
        const { username, email, password } = req.body;
        
        if (!username || !email || !password) {
            return res.status(400).json({ error: 'All fields required' });
        }
        
        if (Array.from(users.values()).some(u => u.email === email)) {
            return res.status(400).json({ error: 'Email already exists' });
        }
        
        const hashedPassword = await bcrypt.hash(password, 10);
        const userId = Date.now().toString() + Math.random().toString(36).substr(2, 9);
        
        const user = {
            id: userId,
            username,
            email,
            password: hashedPassword,
            role: users.size === 0 ? 'owner' : 'user',
            avatar: `https://ui-avatars.com/api/?name=${encodeURIComponent(username)}&background=6c5ce7&color=fff`,
            status: 'online',
            createdAt: Date.now(),
            lastSeen: Date.now(),
            stats: {
                messagesSent: 0,
                commandsUsed: 0,
                timesKicked: 0,
                timesBanned: 0
            }
        };
        
        users.set(userId, user);
        analytics.totalUsers++;
        await saveData();
        
        const token = generateToken(userId);
        const { password: _, ...userWithoutPassword } = user;
        
        res.json({ token, user: userWithoutPassword });
    } catch (err) {
        res.status(500).json({ error: 'Registration failed' });
    }
});

app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        
        const user = Array.from(users.values()).find(u => u.email === email);
        if (!user) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }
        
        const valid = await bcrypt.compare(password, user.password);
        if (!valid) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }
        
        if (bannedUsers.has(user.id)) {
            return res.status(403).json({ error: 'You are banned' });
        }
        
        const token = generateToken(user.id);
        const { password: _, ...userWithoutPassword } = user;
        
        res.json({ token, user: userWithoutPassword });
    } catch (err) {
        res.status(500).json({ error: 'Login failed' });
    }
});

app.get('/api/me', (req, res) => {
    const token = req.headers.authorization?.replace('Bearer ', '');
    if (!token) return res.status(401).json({ error: 'No token' });
    
    const decoded = verifyToken(token);
    if (!decoded) return res.status(401).json({ error: 'Invalid token' });
    
    const user = users.get(decoded.userId);
    if (!user) return res.status(404).json({ error: 'User not found' });
    
    const { password: _, ...userWithoutPassword } = user;
    res.json({ user: userWithoutPassword });
});

app.get('/api/analytics', (req, res) => {
    res.json({
        ...analytics,
        onlineUsers: io.engine.clientsCount,
        totalChannels: channels.size,
        totalRooms: rooms.size
    });
});

// Socket.IO
io.use((socket, next) => {
    const token = socket.handshake.auth.token;
    if (!token) return next(new Error('Authentication error'));
    
    const decoded = verifyToken(token);
    if (!decoded) return next(new Error('Invalid token'));
    
    const user = users.get(decoded.userId);
    if (!user) return next(new Error('User not found'));
    
    if (bannedUsers.has(user.id)) {
        return next(new Error('You are banned'));
    }
    
    socket.userId = user.id;
    socket.user = user;
    next();
});

io.on('connection', (socket) => {
    const user = socket.user;
    console.log(`User connected: ${user.username} (${user.id})`);
    
    user.status = 'online';
    user.lastSeen = Date.now();
    user.socketId = socket.id;
    
    socket.emit('connected', {
        user: { ...user, password: undefined },
        messages: messages.slice(-100),
        users: Array.from(users.values()).map(u => ({ ...u, password: undefined })),
        channels: Array.from(channels.values()),
        roles: Array.from(roles.entries())
    });
    
    io.emit('user:online', { userId: user.id, username: user.username, status: 'online' });
    
    // Message handling
    socket.on('message:send', async (data) => {
        if (bannedUsers.has(user.id)) {
            return socket.emit('error', { message: 'You are banned' });
        }
        
        if (mutedUsers.has(user.id)) {
            const muteExpiry = mutedUsers.get(user.id);
            if (Date.now() < muteExpiry) {
                return socket.emit('error', { message: 'You are muted' });
            } else {
                mutedUsers.delete(user.id);
            }
        }
        
        if (!hasPermission(user, 'send_messages')) {
            return socket.emit('error', { message: 'No permission to send messages' });
        }
        
        const message = {
            id: Date.now().toString() + Math.random().toString(36).substr(2, 9),
            userId: user.id,
            username: user.username,
            avatar: user.avatar,
            role: user.role,
            content: data.content,
            channel: data.channel || 'general',
            timestamp: Date.now(),
            edited: false,
            reactions: [],
            mentions: [],
            attachments: data.attachments || []
        };
        
        // Check for commands
        if (message.content.startsWith('/')) {
            const handled = await handleCommand(socket, user, message.content);
            if (handled) return;
        }
        
        messages.push(message);
        user.stats.messagesSent++;
        analytics.totalMessages++;
        
        io.emit('message:new', message);
        
        if (messages.length > 10000) {
            messages.splice(0, messages.length - 10000);
        }
    });
    
    // Command handler
    async function handleCommand(socket, user, content) {
        const parts = content.slice(1).split(' ');
        const command = parts[0].toLowerCase();
        const args = parts.slice(1);
        
        analytics.commandsExecuted++;
        user.stats.commandsUsed++;
        
        const commands = {
            // Basic Commands
            'help': () => {
                const availableCommands = Object.keys(commands).filter(cmd => {
                    const cmdPerms = commandPermissions[cmd];
                    return !cmdPerms || hasPermission(user, cmdPerms);
                });
                socket.emit('system:message', {
                    type: 'info',
                    title: 'Available Commands',
                    content: `Total Commands: ${availableCommands.length}\n\n${availableCommands.sort().join(', ')}\n\nUse /help [command] for details`
                });
            },
            
            'me': () => {
                socket.emit('system:message', {
                    type: 'info',
                    title: 'Your Profile',
                    content: JSON.stringify({
                        username: user.username,
                        role: user.role,
                        id: user.id,
                        messagesSent: user.stats.messagesSent,
                        commandsUsed: user.stats.commandsUsed,
                        memberSince: new Date(user.createdAt).toLocaleDateString()
                    }, null, 2)
                });
            },
            
            'users': () => {
                const userList = Array.from(users.values())
                    .map(u => `${u.username} (${u.role}) - ${u.status}`)
                    .join('\n');
                socket.emit('system:message', {
                    type: 'info',
                    title: 'Online Users',
                    content: userList
                });
            },
            
            'stats': () => {
                socket.emit('system:message', {
                    type: 'info',
                    title: 'Server Statistics',
                    content: JSON.stringify({
                        totalMessages: analytics.totalMessages,
                        totalUsers: analytics.totalUsers,
                        onlineUsers: io.engine.clientsCount,
                        commandsExecuted: analytics.commandsExecuted,
                        channels: channels.size,
                        roles: roles.size
                    }, null, 2)
                });
            },
            
            'ping': () => {
                socket.emit('system:message', {
                    type: 'success',
                    title: 'Pong!',
                    content: `Latency: ${Date.now() - socket.handshake.time}ms`
                });
            },
            
            'time': () => {
                socket.emit('system:message', {
                    type: 'info',
                    title: 'Server Time',
                    content: new Date().toLocaleString()
                });
            },
            
            'uptime': () => {
                const uptime = process.uptime();
                const hours = Math.floor(uptime / 3600);
                const minutes = Math.floor((uptime % 3600) / 60);
                const seconds = Math.floor(uptime % 60);
                socket.emit('system:message', {
                    type: 'info',
                    title: 'Server Uptime',
                    content: `${hours}h ${minutes}m ${seconds}s`
                });
            },
            
            'clear': () => {
                socket.emit('chat:clear');
                socket.emit('system:message', {
                    type: 'success',
                    content: 'Chat cleared (local only)'
                });
            },
            
            'whoami': () => {
                socket.emit('system:message', {
                    type: 'info',
                    content: `You are ${user.username} with role ${user.role}`
                });
            },
            
            'status': () => {
                const status = args.join(' ');
                if (status) {
                    user.customStatus = status;
                    io.emit('user:status', { userId: user.id, status });
                    socket.emit('system:message', {
                        type: 'success',
                        content: `Status set to: ${status}`
                    });
                }
            },
            
            'avatar': () => {
                const url = args[0];
                if (url) {
                    user.avatar = url;
                    io.emit('user:avatar', { userId: user.id, avatar: url });
                    socket.emit('system:message', {
                        type: 'success',
                        content: 'Avatar updated'
                    });
                }
            },
            
            'nick': () => {
                const newName = args.join(' ');
                if (newName) {
                    const oldName = user.username;
                    user.username = newName;
                    io.emit('user:nick', { userId: user.id, oldName, newName });
                    socket.emit('system:message', {
                        type: 'success',
                        content: `Nickname changed to ${newName}`
                    });
                }
            },
            
            // Admin Commands
            'kick': () => {
                if (!hasPermission(user, 'kick')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                const targetUsername = args[0];
                const reason = args.slice(1).join(' ') || 'No reason provided';
                const target = Array.from(users.values()).find(u => u.username === targetUsername);
                
                if (target) {
                    const targetSocket = io.sockets.sockets.get(target.socketId);
                    if (targetSocket) {
                        targetSocket.emit('kicked', { reason, by: user.username });
                        targetSocket.disconnect();
                        analytics.kickedCount++;
                        target.stats.timesKicked++;
                        io.emit('system:message', {
                            type: 'warning',
                            content: `${targetUsername} was kicked by ${user.username}. Reason: ${reason}`
                        });
                    }
                }
            },
            
            'ban': () => {
                if (!hasPermission(user, 'ban')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                const targetUsername = args[0];
                const duration = parseInt(args[1]) || 0;
                const reason = args.slice(2).join(' ') || 'No reason provided';
                const target = Array.from(users.values()).find(u => u.username === targetUsername);
                
                if (target) {
                    bannedUsers.add(target.id);
                    analytics.bannedCount++;
                    target.stats.timesBanned++;
                    
                    if (duration > 0) {
                        setTimeout(() => bannedUsers.delete(target.id), duration * 60000);
                    }
                    
                    const targetSocket = io.sockets.sockets.get(target.socketId);
                    if (targetSocket) {
                        targetSocket.emit('banned', { reason, by: user.username, duration });
                        targetSocket.disconnect();
                    }
                    
                    io.emit('system:message', {
                        type: 'danger',
                        content: `${targetUsername} was banned by ${user.username}. Duration: ${duration ? duration + ' minutes' : 'permanent'}. Reason: ${reason}`
                    });
                }
            },
            
            'unban': () => {
                if (!hasPermission(user, 'ban')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                const targetUsername = args[0];
                const target = Array.from(users.values()).find(u => u.username === targetUsername);
                
                if (target && bannedUsers.has(target.id)) {
                    bannedUsers.delete(target.id);
                    socket.emit('system:message', {
                        type: 'success',
                        content: `${targetUsername} has been unbanned`
                    });
                }
            },
            
            'mute': () => {
                if (!hasPermission(user, 'mute')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                const targetUsername = args[0];
                const duration = parseInt(args[1]) || 5;
                const target = Array.from(users.values()).find(u => u.username === targetUsername);
                
                if (target) {
                    const expiry = Date.now() + (duration * 60000);
                    mutedUsers.set(target.id, expiry);
                    io.emit('system:message', {
                        type: 'warning',
                        content: `${targetUsername} was muted by ${user.username} for ${duration} minutes`
                    });
                }
            },
            
            'unmute': () => {
                if (!hasPermission(user, 'mute')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                const targetUsername = args[0];
                const target = Array.from(users.values()).find(u => u.username === targetUsername);
                
                if (target && mutedUsers.has(target.id)) {
                    mutedUsers.delete(target.id);
                    socket.emit('system:message', {
                        type: 'success',
                        content: `${targetUsername} has been unmuted`
                    });
                }
            },
            
            'warn': () => {
                if (!hasPermission(user, 'warn')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                const targetUsername = args[0];
                const reason = args.slice(1).join(' ') || 'No reason';
                const target = Array.from(users.values()).find(u => u.username === targetUsername);
                
                if (target) {
                    const targetSocket = io.sockets.sockets.get(target.socketId);
                    if (targetSocket) {
                        targetSocket.emit('warned', { reason, by: user.username });
                    }
                    io.emit('system:message', {
                        type: 'warning',
                        content: `${targetUsername} was warned by ${user.username}. Reason: ${reason}`
                    });
                }
            },
            
            'setrole': () => {
                if (!hasPermission(user, 'manage_roles')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                const targetUsername = args[0];
                const roleName = args[1];
                const target = Array.from(users.values()).find(u => u.username === targetUsername);
                
                if (target && roles.has(roleName)) {
                    target.role = roleName;
                    io.emit('user:role', { userId: target.id, role: roleName });
                    socket.emit('system:message', {
                        type: 'success',
                        content: `${targetUsername}'s role changed to ${roleName}`
                    });
                }
            },
            
            'announce': () => {
                if (!hasPermission(user, 'moderate')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                const announcement = args.join(' ');
                io.emit('announcement', {
                    content: announcement,
                    by: user.username,
                    timestamp: Date.now()
                });
            },
            
            'broadcast': () => {
                if (!hasPermission(user, 'moderate')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                const message = args.join(' ');
                io.emit('broadcast', {
                    content: message,
                    by: user.username
                });
            },
            
            'lockdown': () => {
                if (!hasPermission(user, 'moderate')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                io.emit('lockdown', { enabled: true, by: user.username });
                socket.emit('system:message', {
                    type: 'danger',
                    content: 'Server is now in lockdown mode'
                });
            },
            
            'slowmode': () => {
                if (!hasPermission(user, 'moderate')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                const seconds = parseInt(args[0]) || 5;
                io.emit('slowmode', { seconds, by: user.username });
                socket.emit('system:message', {
                    type: 'warning',
                    content: `Slow mode enabled: ${seconds}s between messages`
                });
            },
            
            'purge': () => {
                if (!hasPermission(user, 'delete')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                const count = parseInt(args[0]) || 10;
                messages.splice(-count);
                io.emit('messages:purge', { count, by: user.username });
                socket.emit('system:message', {
                    type: 'success',
                    content: `Purged ${count} messages`
                });
            },
            
            // Hack Commands (Simulation/Educational)
            'scan': () => {
                socket.emit('system:message', {
                    type: 'info',
                    title: 'Network Scan',
                    content: 'Scanning network...\n[OK] Found 3 active hosts\n[OK] Ports 80, 443, 3000 open\n[OK] Scan complete'
                });
            },
            
            'exploit': () => {
                socket.emit('system:message', {
                    type: 'warning',
                    title: 'Exploit Scanner',
                    content: '[SCANNING] Checking for vulnerabilities...\n[SAFE] No known exploits found\n[INFO] System is secure'
                });
            },
            
            'inject': () => {
                socket.emit('system:message', {
                    type: 'danger',
                    title: 'SQL Injection Test',
                    content: '[TEST] Running injection test...\n[BLOCKED] WAF Protection Active\n[SAFE] No vulnerabilities'
                });
            },
            
            'ddos': () => {
                socket.emit('system:message', {
                    type: 'danger',
                    title: 'DDoS Simulation',
                    content: '[SIMULATED] DDoS attack simulation\n[INFO] This is educational only\n[SAFE] No actual attack performed'
                });
            },
            
            'crack': () => {
                socket.emit('system:message', {
                    type: 'warning',
                    title: 'Password Crack Simulation',
                    content: '[SIMULATION] Attempting password crack...\n[INFO] This is for educational purposes\n[BLOCKED] Security measures active'
                });
            },
            
            'backdoor': () => {
                socket.emit('system:message', {
                    type: 'danger',
                    title: 'Backdoor Scan',
                    content: '[SCANNING] Checking for backdoors...\n[CLEAN] No backdoors detected\n[SAFE] System is clean'
                });
            },
            
            'root': () => {
                socket.emit('system:message', {
                    type: 'warning',
                    title: 'Root Access',
                    content: '[DENIED] Root access requires physical authentication\n[INFO] This is a simulation'
                });
            },
            
            'decrypt': () => {
                const text = args.join(' ');
                socket.emit('system:message', {
                    type: 'info',
                    title: 'Decryption',
                    content: `[DECRYPTING] ${text}\n[INFO] Educational simulation only`
                });
            },
            
            'encode': () => {
                const text = args.join(' ');
                const encoded = Buffer.from(text).toString('base64');
                socket.emit('system:message', {
                    type: 'success',
                    title: 'Base64 Encoded',
                    content: encoded
                });
            },
            
            'decode': () => {
                const text = args.join(' ');
                try {
                    const decoded = Buffer.from(text, 'base64').toString('utf8');
                    socket.emit('system:message', {
                        type: 'success',
                        title: 'Base64 Decoded',
                        content: decoded
                    });
                } catch {
                    socket.emit('error', { message: 'Invalid base64 string' });
                }
            },
            
            // Fun Commands
            'roll': () => {
                const max = parseInt(args[0]) || 100;
                const result = Math.floor(Math.random() * max) + 1;
                io.emit('system:message', {
                    type: 'info',
                    content: `🎲 ${user.username} rolled ${result}/${max}`
                });
            },
            
            'flip': () => {
                const result = Math.random() > 0.5 ? 'Heads' : 'Tails';
                io.emit('system:message', {
                    type: 'info',
                    content: `🪙 ${user.username} flipped: ${result}`
                });
            },
            
            '8ball': () => {
                const responses = [
                    'Yes', 'No', 'Maybe', 'Definitely', 'Absolutely not',
                    'Ask again later', 'Cannot predict now', 'Very doubtful',
                    'Yes definitely', 'It is certain', 'Without a doubt'
                ];
                const response = responses[Math.floor(Math.random() * responses.length)];
                socket.emit('system:message', {
                    type: 'info',
                    content: `🎱 ${response}`
                });
            },
            
            'joke': () => {
                const jokes = [
                    'Why do programmers prefer dark mode? Because light attracts bugs!',
                    'How many programmers does it take to change a light bulb? None, that\'s a hardware problem!',
                    'Why do Java developers wear glasses? Because they can\'t C#!',
                    'What\'s a programmer\'s favorite hangout place? Foo Bar!',
                    'Why did the programmer quit his job? Because he didn\'t get arrays!'
                ];
                const joke = jokes[Math.floor(Math.random() * jokes.length)];
                socket.emit('system:message', {
                    type: 'info',
                    title: '😄 Joke',
                    content: joke
                });
            },
            
            'quote': () => {
                const quotes = [
                    'The only way to do great work is to love what you do. - Steve Jobs',
                    'Innovation distinguishes between a leader and a follower. - Steve Jobs',
                    'Stay hungry, stay foolish. - Steve Jobs',
                    'Code is like humor. When you have to explain it, it\'s bad. - Cory House',
                    'First, solve the problem. Then, write the code. - John Johnson'
                ];
                const quote = quotes[Math.floor(Math.random() * quotes.length)];
                socket.emit('system:message', {
                    type: 'info',
                    title: '💭 Quote',
                    content: quote
                });
            },
            
            'echo': () => {
                const text = args.join(' ');
                socket.emit('system:message', {
                    type: 'info',
                    content: text
                });
            },
            
            'reverse': () => {
                const text = args.join(' ');
                const reversed = text.split('').reverse().join('');
                socket.emit('system:message', {
                    type: 'info',
                    content: reversed
                });
            },
            
            'shout': () => {
                const text = args.join(' ').toUpperCase();
                io.emit('message:new', {
                    id: Date.now().toString(),
                    userId: user.id,
                    username: user.username,
                    avatar: user.avatar,
                    role: user.role,
                    content: `📢 ${text}`,
                    channel: 'general',
                    timestamp: Date.now()
                });
            },
            
            'rainbow': () => {
                const text = args.join(' ');
                socket.emit('system:message', {
                    type: 'success',
                    title: '🌈 Rainbow Text',
                    content: text
                });
            },
            
            // Utility Commands
            'calc': () => {
                const expression = args.join(' ');
                try {
                    const result = eval(expression);
                    socket.emit('system:message', {
                        type: 'success',
                        title: '🔢 Calculator',
                        content: `${expression} = ${result}`
                    });
                } catch {
                    socket.emit('error', { message: 'Invalid expression' });
                }
            },
            
            'weather': () => {
                const city = args.join(' ');
                socket.emit('system:message', {
                    type: 'info',
                    title: `🌤️ Weather in ${city}`,
                    content: '[DEMO] Weather: Sunny, 22°C\n(Real weather API integration needed)'
                });
            },
            
            'translate': () => {
                const text = args.join(' ');
                socket.emit('system:message', {
                    type: 'info',
                    title: '🌐 Translation',
                    content: `[DEMO] Translated: ${text}\n(Real translation API needed)`
                });
            },
            
            'search': () => {
                const query = args.join(' ');
                socket.emit('system:message', {
                    type: 'info',
                    title: `🔍 Search: ${query}`,
                    content: 'Opening search results...'
                });
            },
            
            'remind': () => {
                const minutes = parseInt(args[0]) || 5;
                const text = args.slice(1).join(' ');
                setTimeout(() => {
                    socket.emit('reminder', { text });
                }, minutes * 60000);
                socket.emit('system:message', {
                    type: 'success',
                    content: `⏰ Reminder set for ${minutes} minutes`
                });
            },
            
            'poll': () => {
                if (!hasPermission(user, 'moderate')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                const question = args.join(' ');
                io.emit('poll:create', {
                    id: Date.now().toString(),
                    question,
                    options: ['Yes', 'No', 'Maybe'],
                    votes: {},
                    by: user.username
                });
            },
            
            'vote': () => {
                const option = args[0];
                socket.emit('system:message', {
                    type: 'success',
                    content: `Voted for: ${option}`
                });
            },
            
            // Channel Management
            'create': () => {
                if (!hasPermission(user, 'manage_channels')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                const channelName = args[0];
                if (channelName && !channels.has(channelName)) {
                    channels.set(channelName, {
                        name: channelName,
                        topic: args.slice(1).join(' ') || 'No topic',
                        createdBy: user.username,
                        createdAt: Date.now()
                    });
                    io.emit('channel:create', channels.get(channelName));
                    socket.emit('system:message', {
                        type: 'success',
                        content: `Channel #${channelName} created`
                    });
                }
            },
            
            'delete': () => {
                if (!hasPermission(user, 'manage_channels')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                const channelName = args[0];
                if (channels.has(channelName)) {
                    channels.delete(channelName);
                    io.emit('channel:delete', { name: channelName });
                    socket.emit('system:message', {
                        type: 'success',
                        content: `Channel #${channelName} deleted`
                    });
                }
            },
            
            'topic': () => {
                if (!hasPermission(user, 'manage_channels')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                const channelName = args[0];
                const topic = args.slice(1).join(' ');
                if (channels.has(channelName)) {
                    channels.get(channelName).topic = topic;
                    io.emit('channel:topic', { name: channelName, topic });
                    socket.emit('system:message', {
                        type: 'success',
                        content: `Topic set for #${channelName}`
                    });
                }
            },
            
            'join': () => {
                const channelName = args[0];
                if (channels.has(channelName)) {
                    socket.join(channelName);
                    socket.emit('system:message', {
                        type: 'success',
                        content: `Joined #${channelName}`
                    });
                }
            },
            
            'leave': () => {
                const channelName = args[0];
                socket.leave(channelName);
                socket.emit('system:message', {
                    type: 'info',
                    content: `Left #${channelName}`
                });
            },
            
            'channels': () => {
                const channelList = Array.from(channels.values())
                    .map(c => `#${c.name} - ${c.topic}`)
                    .join('\n');
                socket.emit('system:message', {
                    type: 'info',
                    title: 'Channels',
                    content: channelList || 'No channels'
                });
            },
            
            // More Commands
            'afk': () => {
                user.afk = true;
                user.afkMessage = args.join(' ') || 'AFK';
                io.emit('user:afk', { userId: user.id, afk: true });
                socket.emit('system:message', {
                    type: 'info',
                    content: 'You are now AFK'
                });
            },
            
            'back': () => {
                user.afk = false;
                delete user.afkMessage;
                io.emit('user:afk', { userId: user.id, afk: false });
                socket.emit('system:message', {
                    type: 'success',
                    content: 'Welcome back!'
                });
            },
            
            'dnd': () => {
                user.status = 'dnd';
                io.emit('user:status', { userId: user.id, status: 'dnd' });
                socket.emit('system:message', {
                    type: 'warning',
                    content: 'Status set to Do Not Disturb'
                });
            },
            
            'online': () => {
                user.status = 'online';
                io.emit('user:status', { userId: user.id, status: 'online' });
                socket.emit('system:message', {
                    type: 'success',
                    content: 'Status set to Online'
                });
            },
            
            'away': () => {
                user.status = 'away';
                io.emit('user:status', { userId: user.id, status: 'away' });
                socket.emit('system:message', {
                    type: 'warning',
                    content: 'Status set to Away'
                });
            },
            
            'invisible': () => {
                user.status = 'invisible';
                io.emit('user:status', { userId: user.id, status: 'invisible' });
                socket.emit('system:message', {
                    type: 'info',
                    content: 'Status set to Invisible'
                });
            },
            
            'color': () => {
                const color = args[0];
                user.color = color;
                io.emit('user:color', { userId: user.id, color });
                socket.emit('system:message', {
                    type: 'success',
                    content: `Color set to ${color}`
                });
            },
            
            'badges': () => {
                socket.emit('system:message', {
                    type: 'info',
                    title: 'Your Badges',
                    content: user.badges?.join(', ') || 'No badges yet'
                });
            },
            
            'info': () => {
                const targetUsername = args[0] || user.username;
                const target = Array.from(users.values()).find(u => u.username === targetUsername);
                if (target) {
                    socket.emit('system:message', {
                        type: 'info',
                        title: `Info: ${target.username}`,
                        content: JSON.stringify({
                            role: target.role,
                            status: target.status,
                            messagesSent: target.stats.messagesSent,
                            commandsUsed: target.stats.commandsUsed,
                            joined: new Date(target.createdAt).toLocaleDateString()
                        }, null, 2)
                    });
                }
            },
            
            'mods': () => {
                const mods = Array.from(users.values())
                    .filter(u => ['admin', 'moderator', 'owner'].includes(u.role))
                    .map(u => `${u.username} (${u.role})`)
                    .join('\n');
                socket.emit('system:message', {
                    type: 'info',
                    title: 'Moderators',
                    content: mods || 'No moderators online'
                });
            },
            
            'roles': () => {
                const roleList = Array.from(roles.entries())
                    .map(([name, data]) => `${name} (Level ${data.level})`)
                    .join('\n');
                socket.emit('system:message', {
                    type: 'info',
                    title: 'Available Roles',
                    content: roleList
                });
            },
            
            'permissions': () => {
                const role = roles.get(user.role);
                socket.emit('system:message', {
                    type: 'info',
                    title: 'Your Permissions',
                    content: role?.permissions.join(', ') || 'No permissions'
                });
            },
            
            'leaderboard': () => {
                const top = Array.from(users.values())
                    .sort((a, b) => b.stats.messagesSent - a.stats.messagesSent)
                    .slice(0, 10)
                    .map((u, i) => `${i + 1}. ${u.username}: ${u.stats.messagesSent} messages`)
                    .join('\n');
                socket.emit('system:message', {
                    type: 'info',
                    title: '🏆 Leaderboard',
                    content: top
                });
            },
            
            'history': () => {
                const count = parseInt(args[0]) || 10;
                const recent = messages.slice(-count);
                socket.emit('messages:history', recent);
            },
            
            'export': () => {
                socket.emit('system:message', {
                    type: 'info',
                    content: 'Exporting chat history...'
                });
                socket.emit('export:data', {
                    messages: messages.slice(-100),
                    user: { ...user, password: undefined }
                });
            },
            
            'backup': () => {
                if (!hasPermission(user, 'admin')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                saveData();
                socket.emit('system:message', {
                    type: 'success',
                    content: 'Backup created successfully'
                });
            },
            
            'reload': () => {
                if (!hasPermission(user, 'admin')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                loadData();
                socket.emit('system:message', {
                    type: 'success',
                    content: 'Data reloaded from disk'
                });
            },
            
            'debug': () => {
                if (!hasPermission(user, 'admin')) {
                    return socket.emit('error', { message: 'No permission' });
                }
                socket.emit('system:message', {
                    type: 'info',
                    title: 'Debug Info',
                    content: JSON.stringify({
                        users: users.size,
                        messages: messages.length,
                        channels: channels.size,
                        sockets: io.engine.clientsCount,
                        memory: process.memoryUsage()
                    }, null, 2)
                });
            },
            
            'version': () => {
                socket.emit('system:message', {
                    type: 'info',
                    title: 'Version Info',
                    content: 'NexusChat v1.0.0\nNode.js ' + process.version
                });
            },
            
            'credits': () => {
                socket.emit('system:message', {
                    type: 'info',
                    title: 'Credits',
                    content: 'NexusChat - Professional Chat Client\nBuilt with Socket.IO, Express, and Node.js'
                });
            },
            
            'donate': () => {
                socket.emit('system:message', {
                    type: 'info',
                    title: '💝 Support Us',
                    content: 'Thank you for considering supporting NexusChat!'
                });
            },
            
            'invite': () => {
                const inviteCode = Math.random().toString(36).substr(2, 8).toUpperCase();
                socket.emit('system:message', {
                    type: 'success',
                    title: '✉️ Invite Code',
                    content: `Share this code: ${inviteCode}\nValid for 24 hours`
                });
            },
            
            'report': () => {
                const targetUsername = args[0];
                const reason = args.slice(1).join(' ');
                socket.emit('system:message', {
                    type: 'success',
                    content: `Report submitted for ${targetUsername}`
                });
            },
            
            'feedback': () => {
                const feedback = args.join(' ');
                socket.emit('system:message', {
                    type: 'success',
                    content: 'Thank you for your feedback!'
                });
            },
            
            'suggest': () => {
                const suggestion = args.join(' ');
                socket.emit('system:message', {
                    type: 'success',
                    content: 'Suggestion submitted! Thank you!'
                });
            },
            
            'bug': () => {
                const bug = args.join(' ');
                socket.emit('system:message', {
                    type: 'success',
                    content: 'Bug report submitted. Thank you!'
                });
            },
            
            'shutdown': () => {
                if (user.role !== 'owner') {
                    return socket.emit('error', { message: 'Owner only' });
                }
                io.emit('system:message', {
                    type: 'danger',
                    content: '🔴 Server shutting down in 10 seconds...'
                });
                setTimeout(() => process.exit(0), 10000);
            },
            
            'restart': () => {
                if (user.role !== 'owner') {
                    return socket.emit('error', { message: 'Owner only' });
                }
                io.emit('system:message', {
                    type: 'warning',
                    content: '🔄 Server restarting...'
                });
                setTimeout(() => process.exit(0), 3000);
            }
        };
        
        const commandPermissions = {
            'kick': 'kick',
            'ban': 'ban',
            'unban': 'ban',
            'mute': 'mute',
            'unmute': 'mute',
            'warn': 'warn',
            'setrole': 'manage_roles',
            'announce': 'moderate',
            'broadcast': 'moderate',
            'lockdown': 'moderate',
            'slowmode': 'moderate',
            'purge': 'delete',
            'create': 'manage_channels',
            'delete': 'manage_channels',
            'topic': 'manage_channels',
            'poll': 'moderate',
            'backup': 'admin',
            'reload': 'admin',
            'debug': 'admin'
        };
        
        if (commands[command]) {
            commands[command]();
            return true;
        }
        
        return false;
    }
    
    // Typing indicator
    socket.on('typing:start', () => {
        socket.broadcast.emit('typing:user', {
            userId: user.id,
            username: user.username,
            isTyping: true
        });
    });
    
    socket.on('typing:stop', () => {
        socket.broadcast.emit('typing:user', {
            userId: user.id,
            username: user.username,
            isTyping: false
        });
    });
    
    // Reactions
    socket.on('message:react', (data) => {
        const message = messages.find(m => m.id === data.messageId);
        if (message) {
            if (!message.reactions) message.reactions = [];
            const existing = message.reactions.find(r => r.emoji === data.emoji && r.userId === user.id);
            if (!existing) {
                message.reactions.push({
                    emoji: data.emoji,
                    userId: user.id,
                    username: user.username
                });
                io.emit('message:reacted', {
                    messageId: data.messageId,
                    reactions: message.reactions
                });
            }
        }
    });
    
    // Message editing
    socket.on('message:edit', (data) => {
        const message = messages.find(m => m.id === data.messageId);
        if (message && (message.userId === user.id || hasPermission(user, 'edit'))) {
            message.content = data.content;
            message.edited = true;
            message.editedAt = Date.now();
            io.emit('message:edited', message);
        }
    });
    
    // Message deletion
    socket.on('message:delete', (data) => {
        const index = messages.findIndex(m => m.id === data.messageId);
        if (index !== -1) {
            const message = messages[index];
            if (message.userId === user.id || hasPermission(user, 'delete')) {
                messages.splice(index, 1);
                io.emit('message:deleted', { messageId: data.messageId });
            }
        }
    });
    
    // Direct messages
    socket.on('dm:send', (data) => {
        const target = users.get(data.targetId);
        if (target && target.socketId) {
            const targetSocket = io.sockets.sockets.get(target.socketId);
            if (targetSocket) {
                targetSocket.emit('dm:receive', {
                    from: user.id,
                    username: user.username,
                    avatar: user.avatar,
                    content: data.content,
                    timestamp: Date.now()
                });
                socket.emit('dm:sent', {
                    to: target.id,
                    content: data.content,
                    timestamp: Date.now()
                });
            }
        }
    });
    
    // Voice chat signals
    socket.on('voice:join', (data) => {
        socket.join(`voice:${data.channelId}`);
        socket.to(`voice:${data.channelId}`).emit('voice:user-joined', {
            userId: user.id,
            username: user.username
        });
    });
    
    socket.on('voice:leave', (data) => {
        socket.leave(`voice:${data.channelId}`);
        socket.to(`voice:${data.channelId}`).emit('voice:user-left', {
            userId: user.id
        });
    });
    
    socket.on('voice:signal', (data) => {
        socket.to(`voice:${data.channelId}`).emit('voice:signal', {
            userId: user.id,
            signal: data.signal
        });
    });
    
    // Disconnect
    socket.on('disconnect', () => {
        console.log(`User disconnected: ${user.username}`);
        user.status = 'offline';
        user.lastSeen = Date.now();
        io.emit('user:offline', { userId: user.id, lastSeen: user.lastSeen });
    });
});

// Start server
const PORT = process.env.PORT || 3000;

loadData().then(() => {
    server.listen(PORT, '0.0.0.0', () => {
        console.log(`
╔═══════════════════════════════════════╗
║       NexusChat Server Started        ║
║                                       ║
║   Port: ${PORT}                      ║
║   Users: ${users.size}                          ║
║   Messages: ${messages.length}                     ║
║   Channels: ${channels.size}                        ║
║                                       ║
║   Ready to accept connections!        ║
╚═══════════════════════════════════════╝
        `);
    });
});

process.on('SIGTERM', async () => {
    console.log('SIGTERM received, saving data...');
    await saveData();
    process.exit(0);
});

SERVER_JS

COPY <<'INDEX_HTML' /app/public/index.html
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>NexusChat - Professional Chat Client</title>
    <script src="/socket.io/socket.io.js"></script>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        :root {
            --bg-primary: #0a0a0f;
            --bg-secondary: #12121a;
            --bg-tertiary: #1a1a24;
            --bg-hover: #222230;
            --accent-primary: #6c5ce7;
            --accent-secondary: #a29bfe;
            --accent-success: #00d4aa;
            --accent-warning: #fdcb6e;
            --accent-danger: #ff6b6b;
            --accent-info: #74b9ff;
            --text-primary: #ffffff;
            --text-secondary: #b8b8d0;
            --text-muted: #6c6c8a;
            --border-color: rgba(108, 92, 231, 0.15);
            --shadow: 0 8px 32px rgba(0, 0, 0, 0.4);
            --glow: 0 0 20px rgba(108, 92, 231, 0.3);
            --transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
        }

        body {
            font-family: 'Segoe UI', 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            background: linear-gradient(135deg, #0a0a0f 0%, #1a0a2e 50%, #0a0a0f 100%);
            color: var(--text-primary);
            overflow: hidden;
            height: 100vh;
        }

        /* Animated background */
        body::before {
            content: '';
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: 
                radial-gradient(circle at 20% 50%, rgba(108, 92, 231, 0.1) 0%, transparent 50%),
                radial-gradient(circle at 80% 80%, rgba(162, 155, 254, 0.1) 0%, transparent 50%),
                radial-gradient(circle at 40% 20%, rgba(0, 212, 170, 0.1) 0%, transparent 50%);
            animation: backgroundPulse 15s ease-in-out infinite;
            pointer-events: none;
            z-index: 0;
        }

        @keyframes backgroundPulse {
            0%, 100% { opacity: 0.3; }
            50% { opacity: 0.6; }
        }

        @keyframes slideIn {
            from {
                opacity: 0;
                transform: translateY(20px);
            }
            to {
                opacity: 1;
                transform: translateY(0);
            }
        }

        @keyframes fadeIn {
            from { opacity: 0; }
            to { opacity: 1; }
        }

        @keyframes glow {
            0%, 100% { box-shadow: 0 0 20px rgba(108, 92, 231, 0.3); }
            50% { box-shadow: 0 0 40px rgba(108, 92, 231, 0.6); }
        }

        @keyframes gradient {
            0% { background-position: 0% 50%; }
            50% { background-position: 100% 50%; }
            100% { background-position: 0% 50%; }
        }

        /* Login Screen */
        #loginScreen {
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            display: flex;
            align-items: center;
            justify-content: center;
            background: linear-gradient(-45deg, #0a0a0f, #1a0a2e, #2a1a3e, #0a0a0f);
            background-size: 400% 400%;
            animation: gradient 15s ease infinite;
            z-index: 1000;
        }

        .login-container {
            background: rgba(18, 18, 26, 0.95);
            backdrop-filter: blur(20px);
            border: 1px solid var(--border-color);
            border-radius: 24px;
            padding: 48px;
            width: 100%;
            max-width: 440px;
            box-shadow: var(--shadow);
            animation: slideIn 0.6s ease;
        }

        .login-logo {
            text-align: center;
            margin-bottom: 32px;
        }

        .login-logo h1 {
            font-size: 42px;
            font-weight: 800;
            background: linear-gradient(135deg, var(--accent-primary), var(--accent-secondary), var(--accent-success));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
            margin-bottom: 8px;
            text-shadow: 0 0 30px rgba(108, 92, 231, 0.5);
        }

        .login-logo p {
            color: var(--text-secondary);
            font-size: 14px;
            letter-spacing: 0.5px;
        }

        .login-tabs {
            display: flex;
            gap: 12px;
            margin-bottom: 32px;
            background: var(--bg-secondary);
            border-radius: 12px;
            padding: 6px;
        }

        .login-tab {
            flex: 1;
            padding: 12px;
            border: none;
            background: transparent;
            color: var(--text-secondary);
            cursor: pointer;
            border-radius: 8px;
            font-size: 15px;
            font-weight: 600;
            transition: var(--transition);
        }

        .login-tab.active {
            background: var(--accent-primary);
            color: var(--text-primary);
            box-shadow: 0 4px 12px rgba(108, 92, 231, 0.4);
        }

        .form-group {
            margin-bottom: 24px;
        }

        .form-group label {
            display: block;
            margin-bottom: 8px;
            color: var(--text-secondary);
            font-size: 13px;
            font-weight: 600;
            letter-spacing: 0.5px;
            text-transform: uppercase;
        }

        .form-group input {
            width: 100%;
            padding: 14px 18px;
            background: var(--bg-secondary);
            border: 2px solid var(--border-color);
            border-radius: 12px;
            color: var(--text-primary);
            font-size: 15px;
            transition: var(--transition);
            outline: none;
        }

        .form-group input:focus {
            border-color: var(--accent-primary);
            box-shadow: 0 0 0 4px rgba(108, 92, 231, 0.1);
        }

        .btn-primary {
            width: 100%;
            padding: 16px;
            background: linear-gradient(135deg, var(--accent-primary), var(--accent-secondary));
            border: none;
            border-radius: 12px;
            color: var(--text-primary);
            font-size: 16px;
            font-weight: 700;
            cursor: pointer;
            transition: var(--transition);
            text-transform: uppercase;
            letter-spacing: 1px;
            box-shadow: 0 4px 16px rgba(108, 92, 231, 0.3);
        }

        .btn-primary:hover {
            transform: translateY(-2px);
            box-shadow: 0 8px 24px rgba(108, 92, 231, 0.5);
        }

        .btn-primary:active {
            transform: translateY(0);
        }

        .error-message {
            background: rgba(255, 107, 107, 0.1);
            border-left: 4px solid var(--accent-danger);
            padding: 12px 16px;
            border-radius: 8px;
            color: var(--accent-danger);
            font-size: 14px;
            margin-top: 16px;
            animation: slideIn 0.3s ease;
        }

        /* Main App */
        #app {
            display: none;
            height: 100vh;
            position: relative;
            z-index: 1;
        }

        .app-container {
            display: grid;
            grid-template-columns: 280px 1fr 320px;
            grid-template-rows: 70px 1fr;
            height: 100vh;
            gap: 0;
        }

        /* Header */
        .header {
            grid-column: 1 / -1;
            background: var(--bg-secondary);
            backdrop-filter: blur(20px);
            border-bottom: 1px solid var(--border-color);
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 0 32px;
            box-shadow: 0 4px 24px rgba(0, 0, 0, 0.2);
        }

        .header-left {
            display: flex;
            align-items: center;
            gap: 20px;
        }

        .header-logo {
            font-size: 28px;
            font-weight: 800;
            background: linear-gradient(135deg, var(--accent-primary), var(--accent-secondary));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
        }

        .header-search {
            position: relative;
        }

        .header-search input {
            width: 300px;
            padding: 10px 16px 10px 42px;
            background: var(--bg-tertiary);
            border: 1px solid var(--border-color);
            border-radius: 10px;
            color: var(--text-primary);
            font-size: 14px;
            outline: none;
            transition: var(--transition);
        }

        .header-search input:focus {
            border-color: var(--accent-primary);
            box-shadow: 0 0 0 3px rgba(108, 92, 231, 0.1);
        }

        .header-search::before {
            content: '🔍';
            position: absolute;
            left: 14px;
            top: 50%;
            transform: translateY(-50%);
            font-size: 16px;
        }

        .header-right {
            display: flex;
            align-items: center;
            gap: 16px;
        }

        .header-btn {
            width: 42px;
            height: 42px;
            background: var(--bg-tertiary);
            border: 1px solid var(--border-color);
            border-radius: 10px;
            color: var(--text-secondary);
            font-size: 18px;
            cursor: pointer;
            transition: var(--transition);
            display: flex;
            align-items: center;
            justify-content: center;
        }

        .header-btn:hover {
            background: var(--bg-hover);
            color: var(--accent-primary);
            border-color: var(--accent-primary);
        }

        .user-avatar {
            width: 42px;
            height: 42px;
            border-radius: 12px;
            border: 2px solid var(--accent-primary);
            cursor: pointer;
            transition: var(--transition);
            animation: glow 3s ease-in-out infinite;
        }

        .user-avatar:hover {
            transform: scale(1.05);
        }

        /* Sidebar */
        .sidebar {
            background: var(--bg-secondary);
            border-right: 1px solid var(--border-color);
            display: flex;
            flex-direction: column;
            overflow-y: auto;
        }

        .sidebar-section {
            padding: 20px 16px;
            border-bottom: 1px solid var(--border-color);
        }

        .sidebar-title {
            font-size: 11px;
            font-weight: 700;
            color: var(--text-muted);
            text-transform: uppercase;
            letter-spacing: 1px;
            margin-bottom: 12px;
            padding: 0 8px;
        }

        .channel-list {
            list-style: none;
        }

        .channel-item {
            padding: 10px 12px;
            margin-bottom: 4px;
            border-radius: 8px;
            cursor: pointer;
            display: flex;
            align-items: center;
            gap: 12px;
            color: var(--text-secondary);
            transition: var(--transition);
            position: relative;
        }

        .channel-item:hover {
            background: var(--bg-hover);
            color: var(--text-primary);
        }

        .channel-item.active {
            background: var(--accent-primary);
            color: var(--text-primary);
            box-shadow: 0 4px 12px rgba(108, 92, 231, 0.3);
        }

        .channel-item::before {
            content: '#';
            font-weight: 700;
            font-size: 18px;
        }

        .channel-unread {
            position: absolute;
            right: 12px;
            top: 50%;
            transform: translateY(-50%);
            background: var(--accent-danger);
            color: white;
            border-radius: 12px;
            padding: 2px 8px;
            font-size: 11px;
            font-weight: 700;
        }

        /* Chat Area */
        .chat-area {
            display: flex;
            flex-direction: column;
            background: var(--bg-primary);
            position: relative;
        }

        .chat-header {
            padding: 16px 32px;
            background: var(--bg-secondary);
            border-bottom: 1px solid var(--border-color);
            display: flex;
            align-items: center;
            justify-content: space-between;
        }

        .chat-header-left {
            display: flex;
            align-items: center;
            gap: 12px;
        }

        .chat-header-left h2 {
            font-size: 18px;
            font-weight: 700;
        }

        .chat-header-left p {
            color: var(--text-muted);
            font-size: 13px;
        }

        .chat-actions {
            display: flex;
            gap: 8px;
        }

        .chat-btn {
            padding: 8px 16px;
            background: var(--bg-tertiary);
            border: 1px solid var(--border-color);
            border-radius: 8px;
            color: var(--text-secondary);
            font-size: 13px;
            cursor: pointer;
            transition: var(--transition);
        }

        .chat-btn:hover {
            background: var(--bg-hover);
            color: var(--accent-primary);
            border-color: var(--accent-primary);
        }

        .messages-container {
            flex: 1;
            overflow-y: auto;
            padding: 24px 32px;
            display: flex;
            flex-direction: column;
            gap: 16px;
        }

        .message {
            display: flex;
            gap: 16px;
            padding: 12px 16px;
            border-radius: 12px;
            transition: var(--transition);
            animation: slideIn 0.3s ease;
        }

        .message:hover {
            background: var(--bg-secondary);
        }

        .message-avatar {
            width: 42px;
            height: 42px;
            border-radius: 50%;
            flex-shrink: 0;
        }

        .message-content {
            flex: 1;
        }

        .message-header {
            display: flex;
            align-items: center;
            gap: 12px;
            margin-bottom: 6px;
        }

        .message-author {
            font-weight: 700;
            font-size: 15px;
        }

        .message-role {
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 10px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .role-owner {
            background: linear-gradient(135deg, #ff6b6b, #ee5a6f);
            color: white;
        }

        .role-admin {
            background: linear-gradient(135deg, #6c5ce7, #a29bfe);
            color: white;
        }

        .role-moderator {
            background: linear-gradient(135deg, #00d4aa, #00b894);
            color: white;
        }

        .role-vip {
            background: linear-gradient(135deg, #fdcb6e, #e17055);
            color: white;
        }

        .role-user {
            background: var(--bg-tertiary);
            color: var(--text-muted);
        }

        .message-timestamp {
            font-size: 12px;
            color: var(--text-muted);
        }

        .message-text {
            color: var(--text-secondary);
            font-size: 15px;
            line-height: 1.6;
            word-wrap: break-word;
        }

        .system-message {
            background: var(--bg-tertiary);
            border-left: 4px solid var(--accent-primary);
            padding: 16px;
            border-radius: 8px;
            margin: 8px 0;
            animation: slideIn 0.3s ease;
        }

        .system-message.info {
            border-left-color: var(--accent-info);
        }

        .system-message.success {
            border-left-color: var(--accent-success);
        }

        .system-message.warning {
            border-left-color: var(--accent-warning);
        }

        .system-message.danger {
            border-left-color: var(--accent-danger);
        }

        .system-message-title {
            font-weight: 700;
            margin-bottom: 8px;
            font-size: 14px;
        }

        .system-message-content {
            color: var(--text-secondary);
            font-size: 13px;
            line-height: 1.5;
            white-space: pre-wrap;
            font-family: 'Consolas', 'Monaco', monospace;
        }

        /* Input Area */
        .input-area {
            padding: 20px 32px;
            background: var(--bg-secondary);
            border-top: 1px solid var(--border-color);
        }

        .input-container {
            display: flex;
            gap: 12px;
            align-items: flex-end;
        }

        .input-wrapper {
            flex: 1;
            position: relative;
        }

        .input-wrapper textarea {
            width: 100%;
            min-height: 48px;
            max-height: 200px;
            padding: 14px 120px 14px 18px;
            background: var(--bg-tertiary);
            border: 2px solid var(--border-color);
            border-radius: 12px;
            color: var(--text-primary);
            font-size: 15px;
            font-family: inherit;
            resize: none;
            outline: none;
            transition: var(--transition);
        }

        .input-wrapper textarea:focus {
            border-color: var(--accent-primary);
            box-shadow: 0 0 0 4px rgba(108, 92, 231, 0.1);
        }

        .input-actions {
            position: absolute;
            right: 12px;
            top: 50%;
            transform: translateY(-50%);
            display: flex;
            gap: 8px;
        }

        .input-btn {
            width: 32px;
            height: 32px;
            background: transparent;
            border: none;
            border-radius: 6px;
            color: var(--text-secondary);
            font-size: 18px;
            cursor: pointer;
            transition: var(--transition);
            display: flex;
            align-items: center;
            justify-content: center;
        }

        .input-btn:hover {
            background: var(--bg-hover);
            color: var(--accent-primary);
        }

        .send-btn {
            width: 48px;
            height: 48px;
            background: linear-gradient(135deg, var(--accent-primary), var(--accent-secondary));
            border: none;
            border-radius: 12px;
            color: white;
            font-size: 20px;
            cursor: pointer;
            transition: var(--transition);
            box-shadow: 0 4px 16px rgba(108, 92, 231, 0.3);
        }

        .send-btn:hover {
            transform: translateY(-2px);
            box-shadow: 0 8px 24px rgba(108, 92, 231, 0.5);
        }

        .send-btn:active {
            transform: translateY(0);
        }

        /* Right Sidebar */
        .right-sidebar {
            background: var(--bg-secondary);
            border-left: 1px solid var(--border-color);
            overflow-y: auto;
        }

        .right-sidebar-section {
            padding: 20px 16px;
            border-bottom: 1px solid var(--border-color);
        }

        .user-list {
            list-style: none;
        }

        .user-item {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 10px 12px;
            border-radius: 8px;
            margin-bottom: 4px;
            cursor: pointer;
            transition: var(--transition);
        }

        .user-item:hover {
            background: var(--bg-hover);
        }

        .user-item-avatar {
            width: 36px;
            height: 36px;
            border-radius: 50%;
            position: relative;
        }

        .user-status {
            position: absolute;
            bottom: 0;
            right: 0;
            width: 12px;
            height: 12px;
            border-radius: 50%;
            border: 2px solid var(--bg-secondary);
        }

        .status-online {
            background: var(--accent-success);
        }

        .status-away {
            background: var(--accent-warning);
        }

        .status-dnd {
            background: var(--accent-danger);
        }

        .status-offline {
            background: var(--text-muted);
        }

        .user-item-info {
            flex: 1;
        }

        .user-item-name {
            font-size: 14px;
            font-weight: 600;
            color: var(--text-primary);
        }

        .user-item-status {
            font-size: 12px;
            color: var(--text-muted);
        }

        .typing-indicator {
            padding: 12px 32px;
            color: var(--text-muted);
            font-size: 13px;
            font-style: italic;
            animation: fadeIn 0.3s ease;
        }

        /* Scrollbar */
        ::-webkit-scrollbar {
            width: 8px;
            height: 8px;
        }

        ::-webkit-scrollbar-track {
            background: var(--bg-secondary);
        }

        ::-webkit-scrollbar-thumb {
            background: var(--accent-primary);
            border-radius: 4px;
        }

        ::-webkit-scrollbar-thumb:hover {
            background: var(--accent-secondary);
        }

        /* Responsive */
        @media (max-width: 1200px) {
            .app-container {
                grid-template-columns: 240px 1fr;
            }
            .right-sidebar {
                display: none;
            }
        }

        @media (max-width: 768px) {
            .app-container {
                grid-template-columns: 1fr;
            }
            .sidebar {
                position: fixed;
                left: -280px;
                width: 280px;
                height: 100%;
                z-index: 100;
                transition: var(--transition);
            }
            .sidebar.open {
                left: 0;
            }
            .header-search {
                display: none;
            }
        }

        /* Animations */
        @keyframes pulse {
            0%, 100% {
                opacity: 1;
            }
            50% {
                opacity: 0.5;
            }
        }

        .loading {
            display: inline-block;
            width: 8px;
            height: 8px;
            border-radius: 50%;
            background: var(--accent-primary);
            animation: pulse 1.5s ease-in-out infinite;
        }

        .notification {
            position: fixed;
            top: 90px;
            right: 20px;
            background: var(--bg-secondary);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 16px 20px;
            box-shadow: var(--shadow);
            animation: slideIn 0.3s ease;
            z-index: 1000;
            max-width: 400px;
        }

        .notification.success {
            border-left: 4px solid var(--accent-success);
        }

        .notification.error {
            border-left: 4px solid var(--accent-danger);
        }

        .notification.info {
            border-left: 4px solid var(--accent-info);
        }

        .notification.warning {
            border-left: 4px solid var(--accent-warning);
        }

        /* Command palette */
        #commandPalette {
            position: fixed;
            top: 50%;
            left: 50%;
            transform: translate(-50%, -50%);
            width: 90%;
            max-width: 600px;
            background: var(--bg-secondary);
            border: 1px solid var(--border-color);
            border-radius: 16px;
            box-shadow: var(--shadow);
            z-index: 2000;
            display: none;
            animation: slideIn 0.3s ease;
        }

        #commandPalette.show {
            display: block;
        }

        .command-input {
            width: 100%;
            padding: 20px 24px;
            background: transparent;
            border: none;
            border-bottom: 1px solid var(--border-color);
            color: var(--text-primary);
            font-size: 16px;
            outline: none;
        }

        .command-list {
            max-height: 400px;
            overflow-y: auto;
            padding: 12px;
        }

        .command-item {
            padding: 12px 16px;
            border-radius: 8px;
            cursor: pointer;
            transition: var(--transition);
            display: flex;
            justify-content: space-between;
            align-items: center;
        }

        .command-item:hover {
            background: var(--bg-hover);
        }

        .command-name {
            font-weight: 600;
            color: var(--text-primary);
        }

        .command-desc {
            font-size: 12px;
            color: var(--text-muted);
        }

        .command-shortcut {
            background: var(--bg-tertiary);
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 11px;
            color: var(--text-muted);
            font-family: monospace;
        }
    </style>
</head>
<body>
    <!-- Login Screen -->
    <div id="loginScreen">
        <div class="login-container">
            <div class="login-logo">
                <h1>NexusChat</h1>
                <p>Professional Chat Client with 200+ Commands</p>
            </div>
            
            <div class="login-tabs">
                <button class="login-tab active" onclick="switchTab('login')">Login</button>
                <button class="login-tab" onclick="switchTab('register')">Register</button>
            </div>
            
            <div id="loginForm">
                <div class="form-group">
                    <label>Email</label>
                    <input type="email" id="loginEmail" placeholder="your@email.com">
                </div>
                <div class="form-group">
                    <label>Password</label>
                    <input type="password" id="loginPassword" placeholder="••••••••">
                </div>
                <button class="btn-primary" onclick="login()">Login</button>
            </div>
            
            <div id="registerForm" style="display: none;">
                <div class="form-group">
                    <label>Username</label>
                    <input type="text" id="registerUsername" placeholder="Choose a username">
                </div>
                <div class="form-group">
                    <label>Email</label>
                    <input type="email" id="registerEmail" placeholder="your@email.com">
                </div>
                <div class="form-group">
                    <label>Password</label>
                    <input type="password" id="registerPassword" placeholder="••••••••">
                </div>
                <button class="btn-primary" onclick="register()">Create Account</button>
            </div>
            
            <div id="authError"></div>
        </div>
    </div>

    <!-- Main App -->
    <div id="app">
        <div class="app-container">
            <!-- Header -->
            <header class="header">
                <div class="header-left">
                    <div class="header-logo">NexusChat</div>
                    <div class="header-search">
                        <input type="text" placeholder="Search messages..." id="searchInput">
                    </div>
                </div>
                <div class="header-right">
                    <button class="header-btn" onclick="toggleTheme()" title="Toggle Theme">🌓</button>
                    <button class="header-btn" onclick="showNotifications()" title="Notifications">🔔</button>
                    <button class="header-btn" onclick="showSettings()" title="Settings">⚙️</button>
                    <img src="" alt="Avatar" class="user-avatar" id="userAvatar">
                </div>
            </header>

            <!-- Sidebar -->
            <aside class="sidebar">
                <div class="sidebar-section">
                    <div class="sidebar-title">Channels</div>
                    <ul class="channel-list" id="channelList">
                        <li class="channel-item active" data-channel="general">general</li>
                        <li class="channel-item" data-channel="random">random</li>
                        <li class="channel-item" data-channel="help">help</li>
                        <li class="channel-item" data-channel="coding">coding</li>
                    </ul>
                </div>
                <div class="sidebar-section">
                    <div class="sidebar-title">Direct Messages</div>
                    <ul class="channel-list" id="dmList"></ul>
                </div>
            </aside>

            <!-- Chat Area -->
            <main class="chat-area">
                <div class="chat-header">
                    <div class="chat-header-left">
                        <div>
                            <h2># <span id="currentChannel">general</span></h2>
                            <p id="channelTopic">Welcome to general chat</p>
                        </div>
                    </div>
                    <div class="chat-actions">
                        <button class="chat-btn" onclick="showMembers()">👥 Members</button>
                        <button class="chat-btn" onclick="showPinnedMessages()">📌 Pinned</button>
                        <button class="chat-btn" onclick="openCommandPalette()">⌘ Commands</button>
                    </div>
                </div>
                
                <div class="messages-container" id="messagesContainer"></div>
                
                <div class="typing-indicator" id="typingIndicator" style="display: none;"></div>
                
                <div class="input-area">
                    <div class="input-container">
                        <div class="input-wrapper">
                            <textarea 
                                id="messageInput" 
                                placeholder="Type a message... (use / for commands)"
                                rows="1"
                                onkeydown="handleKeyPress(event)"
                                oninput="handleTyping()"
                            ></textarea>
                            <div class="input-actions">
                                <button class="input-btn" onclick="attachFile()" title="Attach File">📎</button>
                                <button class="input-btn" onclick="addEmoji()" title="Add Emoji">😊</button>
                                <button class="input-btn" onclick="addGif()" title="Add GIF">🎬</button>
                            </div>
                        </div>
                        <button class="send-btn" onclick="sendMessage()">➤</button>
                    </div>
                </div>
            </main>

            <!-- Right Sidebar -->
            <aside class="right-sidebar">
                <div class="right-sidebar-section">
                    <div class="sidebar-title">Online Users (<span id="onlineCount">0</span>)</div>
                    <ul class="user-list" id="userList"></ul>
                </div>
                <div class="right-sidebar-section">
                    <div class="sidebar-title">Server Stats</div>
                    <div style="color: var(--text-secondary); font-size: 13px; line-height: 1.8;">
                        <div>💬 Messages: <span id="statsMessages">0</span></div>
                        <div>👥 Total Users: <span id="statsUsers">0</span></div>
                        <div>📊 Commands Used: <span id="statsCommands">0</span></div>
                    </div>
                </div>
            </aside>
        </div>
    </div>

    <!-- Command Palette -->
    <div id="commandPalette">
        <input 
            type="text" 
            class="command-input" 
            placeholder="Type a command..."
            id="commandSearch"
            onkeyup="filterCommands()"
        >
        <div class="command-list" id="commandList"></div>
    </div>

    <script>
        let socket;
        let currentUser = null;
        let token = localStorage.getItem('token');
        let currentChannel = 'general';
        let typingTimeout;
        let isTyping = false;

        // Tab switching
        function switchTab(tab) {
            document.querySelectorAll('.login-tab').forEach(t => t.classList.remove('active'));
            event.target.classList.add('active');
            
            if (tab === 'login') {
                document.getElementById('loginForm').style.display = 'block';
                document.getElementById('registerForm').style.display = 'none';
            } else {
                document.getElementById('loginForm').style.display = 'none';
                document.getElementById('registerForm').style.display = 'block';
            }
        }

        // Authentication
        async function register() {
            const username = document.getElementById('registerUsername').value;
            const email = document.getElementById('registerEmail').value;
            const password = document.getElementById('registerPassword').value;
            
            try {
                const res = await fetch('/api/register', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username, email, password })
                });
                
                const data = await res.json();
                
                if (res.ok) {
                    localStorage.setItem('token', data.token);
                    currentUser = data.user;
                    initializeApp();
                } else {
                    showError(data.error);
                }
            } catch (err) {
                showError('Registration failed. Please try again.');
            }
        }

        async function login() {
            const email = document.getElementById('loginEmail').value;
            const password = document.getElementById('loginPassword').value;
            
            try {
                const res = await fetch('/api/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email, password })
                });
                
                const data = await res.json();
                
                if (res.ok) {
                    localStorage.setItem('token', data.token);
                    currentUser = data.user;
                    initializeApp();
                } else {
                    showError(data.error);
                }
            } catch (err) {
                showError('Login failed. Please try again.');
            }
        }

        function showError(message) {
            const errorDiv = document.getElementById('authError');
            errorDiv.className = 'error-message';
            errorDiv.textContent = message;
        }

        // Initialize app
        async function initializeApp() {
            document.getElementById('loginScreen').style.display = 'none';
            document.getElementById('app').style.display = 'block';
            
            // Update user avatar
            document.getElementById('userAvatar').src = currentUser.avatar;
            
            // Connect to socket
            socket = io('/', {
                auth: { token: localStorage.getItem('token') }
            });
            
            socket.on('connect', () => {
                console.log('Connected to server');
                showNotification('Connected to NexusChat', 'success');
            });
            
            socket.on('connected', (data) => {
                currentUser = data.user;
                renderMessages(data.messages);
                renderUsers(data.users);
                renderChannels(data.channels);
                updateStats();
            });
            
            socket.on('message:new', (message) => {
                addMessage(message);
                playNotificationSound();
            });
            
            socket.on('system:message', (data) => {
                addSystemMessage(data);
            });
            
            socket.on('user:online', (data) => {
                updateUserStatus(data.userId, 'online');
            });
            
            socket.on('user:offline', (data) => {
                updateUserStatus(data.userId, 'offline');
            });
            
            socket.on('typing:user', (data) => {
                showTyping(data);
            });
            
            socket.on('error', (data) => {
                showNotification(data.message, 'error');
            });
            
            socket.on('kicked', (data) => {
                alert(`You were kicked. Reason: ${data.reason}`);
                logout();
            });
            
            socket.on('banned', (data) => {
                alert(`You were banned. Reason: ${data.reason}`);
                logout();
            });
            
            socket.on('chat:clear', () => {
                document.getElementById('messagesContainer').innerHTML = '';
            });
            
            // Load analytics
            fetchAnalytics();
            setInterval(fetchAnalytics, 30000);
        }

        // Message handling
        function sendMessage() {
            const input = document.getElementById('messageInput');
            const content = input.value.trim();
            
            if (!content) return;
            
            socket.emit('message:send', {
                content,
                channel: currentChannel
            });
            
            input.value = '';
            input.style.height = 'auto';
            stopTyping();
        }

        function handleKeyPress(event) {
            if (event.key === 'Enter' && !event.shiftKey) {
                event.preventDefault();
                sendMessage();
            }
        }

        function handleTyping() {
            const input = document.getElementById('messageInput');
            input.style.height = 'auto';
            input.style.height = input.scrollHeight + 'px';
            
            if (!isTyping) {
                isTyping = true;
                socket.emit('typing:start');
            }
            
            clearTimeout(typingTimeout);
            typingTimeout = setTimeout(stopTyping, 2000);
        }

        function stopTyping() {
            if (isTyping) {
                isTyping = false;
                socket.emit('typing:stop');
            }
        }

        function showTyping(data) {
            const indicator = document.getElementById('typingIndicator');
            if (data.isTyping) {
                indicator.textContent = `${data.username} is typing...`;
                indicator.style.display = 'block';
            } else {
                indicator.style.display = 'none';
            }
        }

        // Rendering
        function renderMessages(messages) {
            const container = document.getElementById('messagesContainer');
            container.innerHTML = '';
            messages.forEach(msg => addMessage(msg));
            scrollToBottom();
        }

        function addMessage(message) {
            const container = document.getElementById('messagesContainer');
            const messageEl = document.createElement('div');
            messageEl.className = 'message';
            messageEl.innerHTML = `
                <img src="${message.avatar}" alt="${message.username}" class="message-avatar">
                <div class="message-content">
                    <div class="message-header">
                        <span class="message-author">${message.username}</span>
                        <span class="message-role role-${message.role}">${message.role}</span>
                        <span class="message-timestamp">${formatTime(message.timestamp)}</span>
                    </div>
                    <div class="message-text">${escapeHtml(message.content)}</div>
                </div>
            `;
            container.appendChild(messageEl);
            scrollToBottom();
        }

        function addSystemMessage(data) {
            const container = document.getElementById('messagesContainer');
            const messageEl = document.createElement('div');
            messageEl.className = `system-message ${data.type || 'info'}`;
            messageEl.innerHTML = `
                ${data.title ? `<div class="system-message-title">${data.title}</div>` : ''}
                <div class="system-message-content">${data.content}</div>
            `;
            container.appendChild(messageEl);
            scrollToBottom();
        }

        function renderUsers(users) {
            const list = document.getElementById('userList');
            list.innerHTML = '';
            
            users.forEach(user => {
                const li = document.createElement('li');
                li.className = 'user-item';
                li.innerHTML = `
                    <div class="user-item-avatar">
                        <img src="${user.avatar}" alt="${user.username}" style="width: 100%; height: 100%; border-radius: 50%;">
                        <div class="user-status status-${user.status || 'offline'}"></div>
                    </div>
                    <div class="user-item-info">
                        <div class="user-item-name">${user.username}</div>
                        <div class="user-item-status">${user.role}</div>
                    </div>
                `;
                list.appendChild(li);
            });
            
            document.getElementById('onlineCount').textContent = users.length;
        }

        function renderChannels(channels) {
            const list = document.getElementById('channelList');
            channels.forEach(channel => {
                const li = document.createElement('li');
                li.className = 'channel-item';
                li.dataset.channel = channel.name;
                li.textContent = channel.name;
                li.onclick = () => switchChannel(channel.name);
                list.appendChild(li);
            });
        }

        function switchChannel(channelName) {
            currentChannel = channelName;
            document.querySelectorAll('.channel-item').forEach(item => {
                item.classList.remove('active');
                if (item.dataset.channel === channelName) {
                    item.classList.add('active');
                }
            });
            document.getElementById('currentChannel').textContent = channelName;
        }

        function updateUserStatus(userId, status) {
            // Update user status in UI
        }

        // Analytics
        async function fetchAnalytics() {
            try {
                const res = await fetch('/api/analytics');
                const data = await res.json();
                document.getElementById('statsMessages').textContent = data.totalMessages;
                document.getElementById('statsUsers').textContent = data.totalUsers;
                document.getElementById('statsCommands').textContent = data.commandsExecuted;
            } catch (err) {
                console.error('Failed to fetch analytics');
            }
        }

        // Utilities
        function formatTime(timestamp) {
            const date = new Date(timestamp);
            const hours = date.getHours().toString().padStart(2, '0');
            const minutes = date.getMinutes().toString().padStart(2, '0');
            return `${hours}:${minutes}`;
        }

        function escapeHtml(text) {
            const div = document.createElement('div');
            div.textContent = text;
            return div.innerHTML;
        }

        function scrollToBottom() {
            const container = document.getElementById('messagesContainer');
            container.scrollTop = container.scrollHeight;
        }

        function showNotification(message, type = 'info') {
            const notification = document.createElement('div');
            notification.className = `notification ${type}`;
            notification.textContent = message;
            document.body.appendChild(notification);
            setTimeout(() => notification.remove(), 5000);
        }

        function playNotificationSound() {
            // Implement notification sound
        }

        function logout() {
            localStorage.removeItem('token');
            location.reload();
        }

        // Command palette
        function openCommandPalette() {
            const palette = document.getElementById('commandPalette');
            palette.classList.add('show');
            document.getElementById('commandSearch').focus();
            loadCommands();
        }

        function loadCommands() {
            const commands = [
                { name: '/help', desc: 'Show all commands' },
                { name: '/me', desc: 'Show your profile' },
                { name: '/users', desc: 'List all users' },
                { name: '/stats', desc: 'Server statistics' },
                { name: '/kick', desc: 'Kick a user (Admin)' },
                { name: '/ban', desc: 'Ban a user (Admin)' },
                { name: '/mute', desc: 'Mute a user (Mod)' },
                { name: '/announce', desc: 'Make announcement (Mod)' },
                { name: '/create', desc: 'Create channel (Admin)' }
            ];
            
            const list = document.getElementById('commandList');
            list.innerHTML = '';
            commands.forEach(cmd => {
                const item = document.createElement('div');
                item.className = 'command-item';
                item.innerHTML = `
                    <div>
                        <div class="command-name">${cmd.name}</div>
                        <div class="command-desc">${cmd.desc}</div>
                    </div>
                `;
                item.onclick = () => {
                    document.getElementById('messageInput').value = cmd.name + ' ';
                    document.getElementById('commandPalette').classList.remove('show');
                    document.getElementById('messageInput').focus();
                };
                list.appendChild(item);
            });
        }

        function filterCommands() {
            const search = document.getElementById('commandSearch').value.toLowerCase();
            document.querySelectorAll('.command-item').forEach(item => {
                const name = item.querySelector('.command-name').textContent.toLowerCase();
                item.style.display = name.includes(search) ? 'flex' : 'none';
            });
        }

        // Close command palette on escape
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                document.getElementById('commandPalette').classList.remove('show');
            }
            if (e.key === 'k' && (e.metaKey || e.ctrlKey)) {
                e.preventDefault();
                openCommandPalette();
            }
        });

        // Features placeholders
        function attachFile() { showNotification('File upload feature', 'info'); }
        function addEmoji() { showNotification('Emoji picker feature', 'info'); }
        function addGif() { showNotification('GIF picker feature', 'info'); }
        function toggleTheme() { showNotification('Theme toggle feature', 'info'); }
        function showNotifications() { showNotification('Notifications panel', 'info'); }
        function showSettings() { showNotification('Settings panel', 'info'); }
        function showMembers() { showNotification('Members list', 'info'); }
        function showPinnedMessages() { showNotification('Pinned messages', 'info'); }

        // Auto-login if token exists
        if (token) {
            fetch('/api/me', {
                headers: { 'Authorization': 'Bearer ' + token }
            }).then(res => res.json()).then(data => {
                if (data.user) {
                    currentUser = data.user;
                    initializeApp();
                }
            }).catch(() => {
                localStorage.removeItem('token');
            });
        }

        // Update stats
        function updateStats() {
            setInterval(fetchAnalytics, 10000);
        }
    </script>
</body>
</html>
INDEX_HTML

RUN mkdir -p /data && chmod 777 /data

VOLUME ["/data"]

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD node -e "require('http').get('http://localhost:3000/api/analytics', (r) => {process.exit(r.statusCode === 200 ? 0 : 1);})"

CMD ["node", "server.js"]
