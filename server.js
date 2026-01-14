const express = require('express');
const axios = require('axios');
const cheerio = require('cheerio');
const session = require('express-session');
const MemoryStore = require('memorystore')(session);
const base64 = require('base-64');
const cache = require('memory-cache');
const helmet = require('helmet');
const cors = require('cors');
const path = require('path');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 5000;

// Middleware
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cors());
app.use(helmet());
app.use(express.static(path.join(__dirname, 'public')));

// Session configuration
app.use(session({
    secret: process.env.SESSION_SECRET || 'ivas-sms-analyzer-secret-key-2024',
    resave: false,
    saveUninitialized: false,
    store: new MemoryStore({
        checkPeriod: 86400000 // 24 hours
    }),
    cookie: {
        maxAge: 24 * 60 * 60 * 1000 // 24 hours
    }
}));

// Logging middleware
app.use((req, res, next) => {
    console.log(`${new Date().toISOString()} - ${req.method} ${req.url}`);
    next();
});

class CookieManager {
    /**
     * Decode base64 encoded cookie strings
     * @param {string} cookieString 
     * @returns {Object}
     */
    static decodeBase64Cookies(cookieString) {
        const cookies = {};
        
        try {
            cookieString = cookieString.trim();
            
            // Try to parse as JSON first
            if (cookieString.startsWith('{') || cookieString.startsWith('[')) {
                try {
                    const cookieData = JSON.parse(cookieString);
                    if (Array.isArray(cookieData)) {
                        cookieData.forEach(item => {
                            if (item.name && item.value) {
                                cookies[item.name] = item.value;
                            }
                        });
                        return cookies;
                    } else if (typeof cookieData === 'object') {
                        return cookieData;
                    }
                } catch (e) {
                    console.debug('JSON parse failed, trying other formats');
                }
            }
            
            // Try base64 decoding
            try {
                const decoded = base64.decode(cookieString);
                console.debug(`Base64 decoded: ${decoded.substring(0, 100)}...`);
                
                // Check if it's JSON
                if (decoded.startsWith('{') || decoded.startsWith('[')) {
                    try {
                        const cookieData = JSON.parse(decoded);
                        if (Array.isArray(cookieData)) {
                            cookieData.forEach(item => {
                                if (item.name && item.value) {
                                    cookies[item.name] = item.value;
                                }
                            });
                            return cookies;
                        } else if (typeof cookieData === 'object') {
                            return cookieData;
                        }
                    } catch (e) {
                        console.debug('Parsed base64 content is not JSON');
                    }
                }
                
                // Check if it's a cookies.txt format
                if (decoded.toLowerCase().includes('domain') && decoded.toLowerCase().includes('name')) {
                    const lines = decoded.split('\n');
                    lines.forEach(line => {
                        if (line.trim() && !line.startsWith('#')) {
                            const parts = line.trim().split('\t');
                            if (parts.length >= 7) {
                                const name = parts[5];
                                const value = parts[6];
                                cookies[name] = value;
                            }
                        }
                    });
                    return cookies;
                }
                
            } catch (e) {
                console.debug(`Base64 decode failed: ${e.message}`);
            }
            
            // Try as raw cookie string
            if (cookieString.includes('=') && (cookieString.includes(';') || cookieString.length > 50)) {
                const pairs = cookieString.split(';');
                pairs.forEach(pair => {
                    if (pair.includes('=')) {
                        const [name, ...valueParts] = pair.trim().split('=');
                        const value = valueParts.join('=');
                        cookies[name] = value;
                    }
                });
                return cookies;
            }
            
        } catch (error) {
            console.error(`Error decoding cookies: ${error.message}`);
        }
        
        return cookies;
    }
    
    /**
     * Validate that cookies have required fields
     * @param {Object} cookies 
     * @returns {Object}
     */
    static validateCookies(cookies) {
        const requiredCookies = ['cf_clearance', 'XSRF-TOKEN', 'ivas_sms_session'];
        const missing = requiredCookies.filter(cookie => !cookies[cookie]);
        return {
            isValid: missing.length === 0,
            missing
        };
    }
}

class IVASDataFetcher {
    constructor(cookies = null) {
        this.cookies = cookies;
        this.headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate, br',
            'DNT': '1',
            'Connection': 'keep-alive',
            'Upgrade-Insecure-Requests': '1',
            'Sec-Fetch-Dest': 'document',
            'Sec-Fetch-Mode': 'navigate',
            'Sec-Fetch-Site': 'none',
            'Sec-Fetch-User': '?1',
        };
    }
    
    /**
     * Test if cookies are valid by accessing the test SMS page
     * @returns {Promise<Object>}
     */
    async testConnection() {
        try {
            const response = await axios.get('https://www.ivasms.com/portal/live/test_sms', {
                headers: this.headers,
                withCredentials: true,
                timeout: 10000,
                ...(this.cookies && {
                    headers: {
                        ...this.headers,
                        'Cookie': Object.entries(this.cookies)
                            .map(([key, value]) => `${key}=${value}`)
                            .join('; ')
                    }
                })
            });
            return { success: response.status === 200, status: response.status };
        } catch (error) {
            console.error(`Connection test failed: ${error.message}`);
            return { success: false, status: error.response?.status || error.message };
        }
    }
    
    /**
     * Fetch the test SMS page
     * @returns {Promise<string|null>}
     */
    async fetchTestSMSPage() {
        try {
            const response = await axios.get('https://www.ivasms.com/portal/live/test_sms', {
                headers: this.headers,
                withCredentials: true,
                timeout: 30000,
                ...(this.cookies && {
                    headers: {
                        ...this.headers,
                        'Cookie': Object.entries(this.cookies)
                            .map(([key, value]) => `${key}=${value}`)
                            .join('; ')
                    }
                })
            });
            return response.status === 200 ? response.data : null;
        } catch (error) {
            console.error(`Error fetching page: ${error.message}`);
            return null;
        }
    }
    
    /**
     * Parse SMS data from HTML content
     * @param {string} htmlContent 
     * @returns {Array}
     */
    parseSMSData(htmlContent) {
        if (!htmlContent) return [];
        
        const $ = cheerio.load(htmlContent);
        const data = [];
        const now = new Date().toISOString().replace('T', ' ').substring(0, 19);
        
        // Look for tables containing SMS data
        let tables = $('table').filter((i, table) => {
            const className = $(table).attr('class') || '';
            return className.includes('table') || className.includes('data') || className.includes('sms');
        });
        
        if (tables.length === 0) {
            tables = $('table');
        }
        
        tables.each((tableIndex, table) => {
            $(table).find('tr').each((rowIndex, row) => {
                const cols = $(row).find('td, th');
                if (cols.length >= 4) {
                    try {
                        const smsData = {
                            sid: cols.eq(0).text().trim(),
                            message: cols.eq(1).text().trim(),
                            service: cols.eq(2).text().trim(),
                            country: cols.eq(3).text().trim(),
                            range: cols.length > 4 ? cols.eq(4).text().trim() : '',
                            content: cols.length > 5 ? cols.eq(5).text().trim() : '',
                            timestamp: now
                        };
                        
                        // Filter for Facebook, Instagram, WhatsApp only
                        const serviceLower = smsData.service.toLowerCase();
                        const keywords = ['facebook', 'instagram', 'whatsapp', 'fb', 'ig', 'wa'];
                        
                        if (keywords.some(keyword => serviceLower.includes(keyword))) {
                            // Clean up service name
                            if (serviceLower.includes('facebook') || serviceLower.includes('fb')) {
                                smsData.service = 'Facebook';
                            } else if (serviceLower.includes('instagram') || serviceLower.includes('ig')) {
                                smsData.service = 'Instagram';
                            } else if (serviceLower.includes('whatsapp') || serviceLower.includes('wa')) {
                                smsData.service = 'WhatsApp';
                            }
                            
                            data.push(smsData);
                        }
                    } catch (error) {
                        console.debug(`Error parsing row: ${error.message}`);
                    }
                }
            });
        });
        
        // If no data found in tables, try to extract from page content
        if (data.length === 0) {
            const text = $.text();
            const lines = text.split('\n');
            
            lines.forEach(line => {
                line = line.trim();
                if (line && line.length > 10) {
                    const lineLower = line.toLowerCase();
                    if (['facebook', 'instagram', 'whatsapp'].some(keyword => lineLower.includes(keyword))) {
                        // Extract SID (alphanumeric code)
                        const sidMatch = line.match(/[A-Z0-9]{8,}/);
                        const sid = sidMatch ? sidMatch[0] : 'N/A';
                        
                        // Extract country
                        const countryMatch = line.match(/[A-Z]{2,3}|[A-Z][a-z]+(?:\s+[A-Z][a-z]+)*/);
                        const country = countryMatch ? countryMatch[0] : 'Unknown';
                        
                        // Determine service
                        let service = 'Unknown';
                        if (lineLower.includes('facebook') || lineLower.includes('fb')) {
                            service = 'Facebook';
                        } else if (lineLower.includes('instagram') || lineLower.includes('ig')) {
                            service = 'Instagram';
                        } else if (lineLower.includes('whatsapp') || lineLower.includes('wa')) {
                            service = 'WhatsApp';
                        }
                        
                        data.push({
                            sid: sid,
                            message: line.length > 100 ? line.substring(0, 100) + '...' : line,
                            service: service,
                            country: country,
                            range: 'N/A',
                            content: line,
                            timestamp: now
                        });
                    }
                }
            });
        }
        
        return data;
    }
    
    /**
     * Get top services by count
     * @param {Array} data 
     * @param {number} limit 
     * @returns {Array}
     */
    getTopServices(data, limit = 10) {
        const serviceCount = {};
        data.forEach(item => {
            const service = item.service;
            serviceCount[service] = (serviceCount[service] || 0) + 1;
        });
        
        return Object.entries(serviceCount)
            .sort((a, b) => b[1] - a[1])
            .slice(0, limit);
    }
    
    /**
     * Filter data by country
     * @param {Array} data 
     * @param {string} country 
     * @returns {Array}
     */
    filterByCountry(data, country) {
        return data.filter(item => 
            item.country.toLowerCase() === country.toLowerCase()
        );
    }
    
    /**
     * Get data from last N minutes
     * @param {Array} data 
     * @param {number} minutes 
     * @returns {Array}
     */
    getRecentData(data, minutes = 5) {
        const cutoffTime = new Date(Date.now() - minutes * 60 * 1000);
        
        return data.filter(item => {
            try {
                const itemTime = new Date(item.timestamp);
                return itemTime > cutoffTime;
            } catch (error) {
                return true; // If timestamp parsing fails, include it anyway
            }
        });
    }
}

// Global fetcher instance
let fetcher = null;

// Authentication middleware
const requireAuth = (req, res, next) => {
    if (!req.session.loggedIn) {
        return res.redirect('/login');
    }
    next();
};

// Routes
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'templates', 'index.html'));
});

app.get('/login', (req, res) => {
    res.sendFile(path.join(__dirname, 'templates', 'login.html'));
});

app.post('/login', async (req, res) => {
    try {
        const cookieString = req.body.cookies || '';
        
        if (!cookieString) {
            return res.status(400).json({ error: 'Please enter cookies' });
        }
        
        // Decode cookies
        const cookies = CookieManager.decodeBase64Cookies(cookieString);
        
        // Validate cookies
        const { isValid, missing } = CookieManager.validateCookies(cookies);
        
        if (!isValid) {
            return res.status(400).json({
                error: `Missing required cookies: ${missing.join(', ')}`
            });
        }
        
        // Test connection with cookies
        fetcher = new IVASDataFetcher(cookies);
        const { success, status } = await fetcher.testConnection();
        
        if (success) {
            // Store cookies in session
            req.session.cookies = cookies;
            req.session.loggedIn = true;
            return res.status(200).json({ success: true, message: 'Login successful' });
        } else {
            return res.status(401).json({
                error: `Connection failed. Status: ${status}`
            });
        }
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ error: 'Internal server error' });
    }
});

app.get('/dashboard', requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'templates', 'dashboard.html'));
});

app.get('/api/refresh-data', requireAuth, async (req, res) => {
    try {
        // Check cache first
        const cacheKey = `sms-data-${req.sessionID}`;
        const cachedData = cache.get(cacheKey);
        
        if (cachedData) {
            return res.json(cachedData);
        }
        
        if (!fetcher) {
            return res.status(401).json({ success: false, error: 'Not logged in' });
        }
        
        // Fetch HTML content
        const html = await fetcher.fetchTestSMSPage();
        if (!html) {
            return res.status(500).json({ success: false, error: 'Failed to fetch page' });
        }
        
        // Parse data
        const allData = fetcher.parseSMSData(html);
        
        // Filter for Facebook, Instagram, WhatsApp only
        const filteredData = allData.filter(item => {
            const service = item.service.toLowerCase();
            return ['facebook', 'instagram', 'whatsapp'].some(keyword => 
                service.includes(keyword)
            );
        });
        
        // Get top services
        const topServices = fetcher.getTopServices(filteredData, 10);
        
        // Get recent data (last 5 minutes)
        const recentData = fetcher.getRecentData(filteredData, 5);
        
        // Group by country
        const countries = {};
        filteredData.forEach(item => {
            const country = item.country || 'Unknown';
            if (!countries[country]) {
                countries[country] = [];
            }
            countries[country].push(item);
        });
        
        // Sort countries by SMS count
        const sortedCountries = Object.fromEntries(
            Object.entries(countries)
                .sort((a, b) => b[1].length - a[1].length)
        );
        
        const responseData = {
            success: true,
            total: filteredData.length,
            topServices: topServices,
            recentData: recentData.slice(0, 20),
            countries: Object.fromEntries(
                Object.entries(sortedCountries)
                    .map(([k, v]) => [k, v.slice(0, 10)])
            ),
            allData: filteredData.slice(0, 50),
            lastUpdate: new Date().toISOString().replace('T', ' ').substring(0, 19)
        };
        
        // Cache for 60 seconds
        cache.put(cacheKey, responseData, 60000);
        
        res.json(responseData);
    } catch (error) {
        console.error('Error in refresh-data:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

app.get('/api/country/:country', requireAuth, async (req, res) => {
    try {
        if (!fetcher) {
            return res.status(401).json({ success: false, error: 'Not logged in' });
        }
        
        const html = await fetcher.fetchTestSMSPage();
        if (html) {
            const allData = fetcher.parseSMSData(html);
            const countryData = allData.filter(item => 
                item.country.toLowerCase() === req.params.country.toLowerCase()
            );
            
            // Filter for Facebook, Instagram, WhatsApp
            const filteredData = countryData.filter(item => {
                const service = item.service.toLowerCase();
                return ['facebook', 'instagram', 'whatsapp'].some(keyword => 
                    service.includes(keyword)
                );
            });
            
            return res.json({
                success: true,
                country: req.params.country,
                data: filteredData,
                count: filteredData.length
            });
        }
        
        res.status(404).json({ success: false, error: 'No data found' });
    } catch (error) {
        console.error('Error in country data:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

app.get('/api/service/:service', requireAuth, async (req, res) => {
    try {
        if (!fetcher) {
            return res.status(401).json({ success: false, error: 'Not logged in' });
        }
        
        const html = await fetcher.fetchTestSMSPage();
        if (html) {
            const allData = fetcher.parseSMSData(html);
            const serviceLower = req.params.service.toLowerCase();
            
            // Map service names
            const serviceMap = {
                facebook: ['facebook', 'fb'],
                instagram: ['instagram', 'ig'],
                whatsapp: ['whatsapp', 'wa']
            };
            
            let serviceKeywords = [];
            for (const [key, keywords] of Object.entries(serviceMap)) {
                if (serviceLower.includes(key) || keywords.some(kw => serviceLower.includes(kw))) {
                    serviceKeywords = [...keywords, key];
                    break;
                }
            }
            
            if (serviceKeywords.length === 0) {
                serviceKeywords = [serviceLower];
            }
            
            const serviceData = allData.filter(item => {
                const itemService = item.service.toLowerCase();
                return serviceKeywords.some(keyword => itemService.includes(keyword));
            });
            
            return res.json({
                success: true,
                service: req.params.service,
                data: serviceData,
                count: serviceData.length
            });
        }
        
        res.status(404).json({ success: false, error: 'No data found' });
    } catch (error) {
        console.error('Error in service data:', error);
        res.status(500).json({ success: false, error: error.message });
    }
});

app.get('/logout', (req, res) => {
    req.session.destroy();
    fetcher = null;
    res.redirect('/');
});

app.get('/status', (req, res) => {
    res.json({
        loggedIn: !!req.session.loggedIn,
        hasCookies: !!req.session.cookies
    });
});

// Error handling middleware
app.use((err, req, res, next) => {
    console.error(err.stack);
    res.status(500).json({ error: 'Something went wrong!' });
});

app.use((req, res) => {
    res.status(404).json({ error: 'Route not found' });
});

app.listen(PORT, () => {
    console.log(`IVAS SMS Analyzer running on port ${PORT}`);
});