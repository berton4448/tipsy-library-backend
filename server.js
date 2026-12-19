require('dotenv').config();
const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');

const app = express();

const auth = require('./middleware/auth');

// --- 引入新套件 ---
const bcrypt = require('bcryptjs'); // 加密用的
const jwt = require('jsonwebtoken'); // 產生 Token 用的
const { OAuth2Client } = require('google-auth-library');
const googleClient = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);
const rateLimit = require('express-rate-limit'); // 防駭限流
const crypto = require('crypto'); // 產生隨機 Token 用的
const nodemailer = require('nodemailer'); // 寄發 Email 用的
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY); // Stripe 金流
/* const mongoSanitize = require('express-mongo-sanitize'); // 先暫時關閉避免報錯 */

// --- 引入 User 模型 ---
const User = require('./models/User');

// 讓伺服器優先使用雲端環境指定的 PORT，如果沒有（本地端）才用 3000
const port = process.env.PORT || 3000;

// Render terminates HTTPS at its reverse proxy. Trust only the directly connected proxy.
app.set('trust proxy', 1);
app.disable('x-powered-by');
const publicSite = 'https://berton4448.github.io/--ZEN-bo-xum';
const allowedOrigins = new Set([new URL(publicSite).origin, 'https://tipsy-server.onrender.com']);
app.use(cors({
    origin(origin, callback) { callback(null, !origin || allowedOrigins.has(origin)); },
    methods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use((req, res, next) => {
    res.set('X-Content-Type-Options', 'nosniff');
    res.set('X-Frame-Options', 'DENY');
    res.set('Referrer-Policy', 'no-referrer');
    if (req.secure) res.set('Strict-Transport-Security', 'max-age=31536000');
    res.set('Cache-Control', 'no-store');
    next();
});
const validEmail = value => typeof value === 'string' && value.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
const validPassword = value => typeof value === 'string' && value.length >= 8 &&
    Buffer.byteLength(value, 'utf8') <= 72;
const JWT_SECRET = process.env.JWT_SECRET;
const signingReady = typeof JWT_SECRET === 'string' && JWT_SECRET.length >= 32;
function requireSigning(req, res, next) {
    if (!signingReady) return res.status(503).json({message: '會員服務暫時無法使用'});
    next();
}
function publicUser(user) {
    return { id: user._id, _id: user._id, username: user.username, email: user.email,
        role: user.role, avatar: user.avatar, isSponsor: user.isSponsor,
        favorites: user.favorites || [] };
}

// --- Stripe Webhook (必須放在 express.json 之前) ---
app.post('/api/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
    const rawBody = req.body;
    const signature = req.headers['stripe-signature'];
    const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;

    if (!webhookSecret) {
        console.error('⚠️ 找不到 STRIPE_WEBHOOK_SECRET！');
        return res.status(400).send('Webhook Secret Not Set');
    }

    let event;
    try {
        event = stripe.webhooks.constructEvent(rawBody, signature, webhookSecret);
    } catch (err) {
        console.error(`⚠️ Webhook 簽章驗證失敗:`, err.message);
        return res.status(400).send(`Webhook Error: ${err.message}`);
    }

    if (event.type === 'checkout.session.completed') {
        const session = event.data.object;
        const userId = session.metadata?.userId;

        if (userId) {
            try {
                // 從資料庫找出該名使用者並升級為乾爹 (使用精準更新避開驗證)
                const updateQuery = { $set: { isSponsor: true } };

                // 如果有傳回總金額，使用 $inc 自動累加
                if (session.amount_total) {
                    updateQuery.$inc = { totalDonation: session.amount_total / 100 };
                }

                const updatedUser = await User.findByIdAndUpdate(
                    userId,
                    updateQuery,
                    { new: true } // 不加 runValidators，直接強制更新
                );

                if (updatedUser) {
                    // 容錯處理：如果舊帳號沒名字，改顯示 Email
                    const displayName = updatedUser.username || updatedUser.email || '神秘客';
                    console.log(`🎉 恭喜！使用者 ${displayName} 成為微醺乾爹！`);
                } else {
                    console.log(`⚠️ 找不到使用者 ${userId}，無法升級。`);
                }
            } catch (error) {
                console.error('更新乾爹狀態失敗:', error);
            }
        }
    }
    res.json({ received: true });
});

app.use(express.json({limit: '100kb'}));

// --- 資安設定 ---
/* app.use(mongoSanitize()); */

// 登入/註冊限流器 (同一 IP，15 分鐘內只能試 100 次)
const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100,
    message: '請求次數過多，請稍後再試'
});
app.use('/api', limiter);
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 15,
    standardHeaders: 'draft-8', legacyHeaders: false,
    message: {message: '請求次數過多，請稍後再試'} });
app.use(['/api/register','/api/login','/api/google-login','/api/forgot-password','/api/reset-password'], authLimiter, requireSigning);


// ==========================================
// 🚀 會員系統路由 (Auth Routes)
// ==========================================

// 1. [註冊 API] POST /api/register
app.post('/api/register', async (req, res) => {

    try {
        const { username, email: rawEmail, password } = req.body || {};
        if (typeof username !== 'string' || !username.trim() || username.length > 80 ||
            !validEmail(rawEmail) || !validPassword(password)) {
            return res.status(400).json({ message: '請填寫有效的名稱、Email 及至少 8 字元且不超過 72 位元組的密碼' });
        }
        const email = rawEmail.trim().toLowerCase();

        // 檢查重複 Email
        const existingUser = await User.findOne({ email });
        if (existingUser) {
            return res.status(400).json({ message: '此 Email 已經被註冊過了' });
        }

        // 密碼加密
        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);

        // 建立使用者
        const newUser = await User.create({
            username: username.trim(),
            email,
            password: hashedPassword,
        });

        // 發放 Token
        const token = jwt.sign(
            { id: newUser._id },
            JWT_SECRET,
            { expiresIn: '1d', algorithm: 'HS256' }
        );

        // 回傳成功
        res.status(201).json({
            success: true,
            message: '註冊成功！歡迎加入微醺圖書館',
            token,
            user: publicUser(newUser)
        });

    } catch (error) {
        console.error("註冊錯誤:", error.name);
        res.status(500).json({ message: '伺服器錯誤' });
    }
});


// 2. [登入 API] POST /api/login
app.post('/api/login', async (req, res) => {
    try {
        const { email: rawEmail, password } = req.body || {};
        if (!validEmail(rawEmail) || typeof password !== 'string' || !password ||
            Buffer.byteLength(password, 'utf8') > 72) {
            return res.status(400).json({ message: '請輸入有效的 Email 和密碼' });
        }
        const email = rawEmail.trim().toLowerCase();

        // 找使用者 (包含密碼欄位)
        const user = await User.findOne({ email }).select('+password');

        if (!user) {
            return res.status(401).json({ message: 'Email 或密碼錯誤' });
        }

        // 檢查是否被鎖定 (防駭)
        if (user.lockUntil && user.lockUntil > Date.now()) {
            return res.status(403).json({
                message: '帳號暫時鎖定中，請 15 分鐘後再試'
            });
        }

        // 比對密碼
        const isMatch = typeof user.password === 'string' && await bcrypt.compare(password, user.password);

        if (!isMatch) {
            // 密碼錯 -> 增加錯誤次數
            user.loginAttempts += 1;

            // 連錯 5 次鎖定
            if (user.loginAttempts >= 5) {
                user.lockUntil = Date.now() + 15 * 60 * 1000; // 鎖 15 分鐘
                await user.save();
                return res.status(403).json({ message: '錯誤次數過多，帳號已鎖定 15 分鐘' });
            }

            await user.save();
            return res.status(401).json({ message: 'Email 或密碼錯誤' });
        }

        // 登入成功 -> 重置錯誤計數
        user.loginAttempts = 0;
        user.lockUntil = undefined;
        await user.save();

        // 發放 Token
        const token = jwt.sign(
            { id: user._id },
            JWT_SECRET,
            { expiresIn: '1d', algorithm: 'HS256' }
        );

        res.status(200).json({
            success: true,
            message: '登入成功！',
            token,
            user: publicUser(user)
        });

    } catch (error) {
        console.error("登入錯誤:", error.name);
        res.status(500).json({ message: '伺服器錯誤' });
    }
});


// 2.5 [Google 登入 API] POST /api/google-login
app.post('/api/google-login', async (req, res) => {
    try {
        const { token } = req.body || {};
        if (!process.env.GOOGLE_CLIENT_ID || typeof token !== 'string' || token.length > 16384)
            return res.status(400).json({message: 'Google 驗證失敗'});

        // 1. 向 Google 驗證這張 Token 是不是真的
        const ticket = await googleClient.verifyIdToken({
            idToken: token,
            audience: process.env.GOOGLE_CLIENT_ID,
        });

        // 2. 拿出使用者的 Google 資料
        const payload = ticket.getPayload();
        const { sub: googleId, email: rawEmail, name, picture, email_verified, hd } = payload || {};
        if (typeof googleId !== 'string' || !validEmail(rawEmail) || email_verified !== true)
            return res.status(401).json({message: 'Google 驗證失敗'});
        const email = rawEmail.toLowerCase();
        // Google sub 為固定身分；非 Gmail 或 Workspace 信箱不自動綁定既有帳號。
        let user = await User.findOne({ googleId });
        if (!user) {
            const existing = await User.findOne({ email });
            if (existing) {
                if (existing.googleId || !(email.endsWith('@gmail.com') || (typeof hd === 'string' && hd === email.split('@')[1])))
                    return res.status(401).json({message: '無法自動連結此帳號，請使用原本的登入方式'});
                // Only bind if Google is authoritative for the email and no other sub is linked.
                user = await User.findOneAndUpdate(
                    {_id: existing._id, $or:[{googleId: {$exists:false}}, {googleId: null}, {googleId: ''}]},
                    {$set: {googleId}}, {new: true}
                );
                if (!user) return res.status(401).json({message: '無法連結帳號'});
            } else {
                user = await User.create({ username: typeof name === 'string' ? name.slice(0,80) : 'Google 使用者',
                    email, googleId, avatar: typeof picture === 'string' && picture.startsWith('https://') ? picture : undefined });
            }
        }

        // 5. 發放我們自己的微醺 Token
        const jwtToken = jwt.sign(
            { id: user._id },
            JWT_SECRET,
            { expiresIn: '1d', algorithm: 'HS256' }
        );

        res.status(200).json({
            success: true,
            message: 'Google 登入成功！',
            token: jwtToken,
            user: publicUser(user)
        });

    } catch (error) {
        console.error("Google 登入錯誤:", error.name);
        res.status(401).json({ message: 'Google 驗證失敗' });
    }
});


// 2.6 [忘記密碼 API] POST /api/forgot-password
app.post('/api/forgot-password', async (req, res) => {
    try {
        const { email: rawEmail } = req.body || {};
        if (!validEmail(rawEmail)) return res.status(400).json({message: '請輸入有效 Email'});
        if (!process.env.EMAIL_USER || !process.env.EMAIL_PASS)
            return res.status(503).json({message: '密碼重設信件服務暫時無法使用'});
        const email = rawEmail.trim().toLowerCase();
        const user = await User.findOne({ email });
        if (!user) return res.json({success: true, message: '若信箱存在且可重設密碼，將寄送重設信件。'});

        // 產生隨機 Token
        const resetToken = crypto.randomBytes(20).toString('hex');

        // 加密存入資料庫
        user.resetPasswordToken = crypto.createHash('sha256').update(resetToken).digest('hex');
        user.resetPasswordExpire = Date.now() + 10 * 60 * 1000; // 10 分鐘後過期

        // 由於可能有些必填欄位在註冊時沒填(例如 googleId 註冊的使用者沒有密碼)，使用 validateBeforeSave: false 跳過驗證
        await user.save({ validateBeforeSave: false });

        // 設定 nodemailer
        const transporter = nodemailer.createTransport({
            service: 'gmail',
            auth: {
                user: process.env.EMAIL_USER,
                pass: process.env.EMAIL_PASS
            }
        });

        // 寄送 Email (包含指向重設密碼頁面的連結)
        // 使用 127.0.0.1:5500 作為前端網址以供 Live Server 測試
        const clientUrl = publicSite;
        const resetUrl = `${clientUrl}/reset-password.html?token=${resetToken}`;

        const message = `
            <div style="background-color: #121212; color: #f5f5f7; padding: 40px 20px; font-family: 'Noto Serif TC', serif, sans-serif; text-align: center; border: 1px solid #d4af37; max-width: 600px; margin: 0 auto; border-radius: 8px;">
                <h2 style="color: #d4af37; letter-spacing: 2px;">微醺圖書館</h2>
                <hr style="border: 0; border-top: 1px solid rgba(212, 175, 55, 0.3); margin: 20px 0;">
                <h3 style="color: #f5f5f7; font-weight: normal;">忘記了通往館內的密語嗎？</h3>
                <p style="color: #a0a0a0; line-height: 1.6; margin-bottom: 30px; font-size: 15px;">
                    夜深了，別讓迷失的記憶阻擋您品酩的時光。<br>
                    我們收到了一份為您重新設定密碼的請求。<br>
                    請點擊下方的封印，以重啟您專屬的微醺之門。
                </p>
                <a href="${resetUrl}" style="background-color: #d4af37; color: #000; padding: 12px 30px; text-decoration: none; border-radius: 4px; font-weight: bold; display: inline-block; font-size: 16px; letter-spacing: 1px; transition: 0.3s; box-shadow: 0 4px 15px rgba(212, 175, 55, 0.3);">
                    點此重設您的密碼
                </a>
                <p style="margin-top: 40px; font-size: 0.8em; color: #666; line-height: 1.5;">
                    ※ 此連結的法力將於 <strong>10 分鐘</strong>後失效。<br>
                    若您未曾提出此請求，請忽略這封信件。<br><br>
                    若按鈕無法點擊，請複製以下網址至瀏覽器：<br>
                    <span style="color: #d4af37; word-break: break-all;">${resetUrl}</span>
                </p>
            </div>
        `;

        await transporter.sendMail({
            from: `"微醺圖書館" <${process.env.EMAIL_USER}>`,
            to: user.email,
            subject: '微醺圖書館 - 密碼重設連結',
            html: message
        });

        res.status(200).json({ success: true, message: '若信箱存在且可重設密碼，將寄送重設信件。' });
    } catch (error) {
        console.error("忘記密碼錯誤:", error.name);

        res.status(500).json({ message: 'Email 寄送失敗，系統錯誤' });
    }
});

// 2.7 [重設密碼 API] PATCH /api/reset-password/:token
app.patch('/api/reset-password', async (req, res) => {
    try {
        // 將 URL 取得的 token 加密回原本存入資料庫的樣子，來找人
        const { token } = req.body || {};
        if (typeof token !== 'string' || !/^[0-9a-f]{40}$/i.test(token))
            return res.status(400).json({message: 'Token 無效或已過期'});
        const resetPasswordToken = crypto.createHash('sha256').update(token).digest('hex');

        const { password } = req.body || {};
        if (!validPassword(password)) {
            return res.status(400).json({ message: '新密碼須至少 8 字元，且不超過 72 位元組' });
        }
        // 原子性地使用一次性 token，避免並發請求重複重設。
        const query = { resetPasswordToken, resetPasswordExpire: { $gt: Date.now() } };
        if (!await User.exists(query)) return res.status(400).json({message: 'Token 無效或已過期'});
        const hash = await bcrypt.hash(password, 10);
        const user = await User.findOneAndUpdate(
            { resetPasswordToken, resetPasswordExpire: { $gt: Date.now() } },
            { $set: { password: hash, loginAttempts: 0 }, $unset: { resetPasswordToken: '', resetPasswordExpire: '', lockUntil: '' } },
            { new: true }
        );
        if (!user) return res.status(400).json({message: 'Token 無效或已過期'});

        res.status(200).json({ success: true, message: '密碼重設成功，請重新登入' });
    } catch (error) {
        console.error("重設密碼錯誤:", error.name);
        res.status(500).json({ message: '系統錯誤' });
    }
});


// 3. [VIP 路由] 獲取個人資料 (GET /api/me)
// 注意：我們中間插了一個 auth，這就是讓保全先檢查！
app.get('/api/me', auth, async (req, res) => {
    // 如果程式跑到這裡，代表已經通過 auth 檢查了
    // 我們可以直接用 req.user 拿到是誰
    res.status(200).json({
        success: true,
        message: '歡迎進入 VIP 區域！',
        user: publicUser(req.user)
    });
});


// ==========================================
// 🍸 酒單系統與資料庫 (Database & Cocktails)
// ==========================================

const MONGODB_URI = process.env.MONGODB_URI;

mongoose.connect(MONGODB_URI)
    .then(() => console.log("☁️  恭喜！成功連線到 MongoDB 雲端資料庫！"))
    .catch(err => console.error("❌ 資料庫連線失敗：", err.name));

const cocktailSchema = new mongoose.Schema({
    id: Number,
    name: String,
    base: mongoose.Schema.Types.Mixed,
    abvLevel: String,
    abvDisplay: String,
    taste: String,
    ingredients: String,
    story: String,
    img: String,
    method: String,
    glass: String,
    steps: [String]
});

const Cocktail = mongoose.model('Cocktail', cocktailSchema);

const materialSchema = new mongoose.Schema({
    name: { type: String, required: true, index: true },
    brand: String,
    price: String,
    desc: String,
    stores: [String],
    img: String
});

const Material = mongoose.model('Material', materialSchema);

app.get('/', (req, res) => {
    res.send('<h1>微醺圖書館後端 - 資料庫連線版 🍸</h1>');
});

app.get('/api/cocktails', async (req, res) => {
    try {
        const cocktails = await Cocktail.find().select('_id id name base abvDisplay abvLevel taste ingredients story method glass steps img available_stores material_refs avgRating ratingCount').lean();
        res.set('Cache-Control', 'public, max-age=300, stale-while-revalidate=3600');
        res.json(cocktails);
    } catch (error) {
        res.status(500).json({ message: "伺服器錯誤" });
    }
});

app.get('/api/materials/:name', async (req, res) => {
    try {
        const materialName = req.params.name;
        if (typeof materialName !== 'string' || materialName.length > 100)
            return res.status(400).json({message: '材料名稱格式錯誤'});
        const literal = materialName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const material = await Material.findOne({ name: { $regex: literal, $options: 'i' } });

        if (!material) {
            return res.status(404).json({ success: false, message: '此材料正在館藏編入中...' });
        }
        res.status(200).json({ success: true, material });
    } catch (error) {
        console.error("獲取材料失敗:", error);
        res.status(500).json({ success: false, message: "伺服器錯誤" });
    }
});


// [收藏/取消收藏 API] POST /api/cocktails/:id/collect
// 💡 注意：這裡加了 auth，代表只有登入的人才能按收藏
app.post('/api/cocktails/:id/collect', auth, async (req, res) => {
    try {
        const cocktailId = req.params.id;
        if (!mongoose.isValidObjectId(cocktailId)) return res.status(400).json({message: '酒譜 ID 格式無效'});

        // 修正這裡：同時支援 req.user._id 或 req.user.id，避免 undefined
        const userId = req.user._id || req.user.id;

        if (!userId) {
            return res.status(401).json({ success: false, message: '無法識別使用者身分，請重新登入' });
        }

        // 1. 先確認這杯酒存不存在 (避免收藏到幽靈)
        const cocktail = await Cocktail.findById(cocktailId);
        if (!cocktail) {
            return res.status(404).json({ message: '找不到這杯酒' });
        }

        // 2. 找這個使用者
        const user = await User.findById(userId);

        // 3. 檢查是不是已經收藏過了
        // 強制把所有 ID 轉成字串來比對，最安全
        const cocktailIdStr = cocktailId.toString();
        const isCollected = user.favorites.some(favId => favId.toString() === cocktailIdStr);

        if (isCollected) {
            // A. 如果已經收藏 -> 移除 (過濾掉相同的 ID)
            user.favorites = user.favorites.filter(favId => favId.toString() !== cocktailIdStr);

            // 💡 關鍵：加上 validateBeforeSave: false，避免其他無關欄位阻擋儲存
            await user.save({ validateBeforeSave: false });

            return res.status(200).json({
                success: true,
                message: '已移除收藏',
                favorites: user.favorites
            });
        } else {
            // B. 如果還沒收藏 -> 加入
            user.favorites.push(cocktailIdStr);

            // 💡 關鍵：同樣加上 validateBeforeSave: false
            await user.save({ validateBeforeSave: false });

            return res.status(200).json({
                success: true,
                message: '已加入收藏 ❤️',
                favorites: user.favorites
            });
        }

    } catch (error) {
        console.error("收藏失敗:", error);
        res.status(500).json({ message: '伺服器錯誤' });
    }
});

// ==========================================
// 🛡️ CMS 後台管理路由 (Admin Routes)
// ==========================================

// 權限驗證：只允許總管訪問
const adminAuth = (req, res, next) => {
    if (req.user && req.user.role === 'admin') {
        next();
    } else {
        res.status(403).json({ success: false, message: '權限不足：您不是微醺圖書館總管！' });
    }
};

// 1. [新增酒譜] POST /api/admin/cocktails
app.post('/api/admin/cocktails', auth, adminAuth, async (req, res) => {
    try {
        const newCocktail = new Cocktail(req.body);

        // 如果沒有輸入自訂 ID，自動抓取目前最大 ID + 1
        if (!newCocktail.id) {
            const lastCocktail = await Cocktail.findOne().sort('-id');
            newCocktail.id = lastCocktail && lastCocktail.id ? lastCocktail.id + 1 : 1;
        }

        await newCocktail.save();
        res.status(201).json({ success: true, message: '成功新增一杯酒譜！', cocktail: newCocktail });
    } catch (error) {
        console.error("【新增酒譜】錯誤:", error);
        res.status(500).json({ success: false, message: '新增失敗，伺服器發生錯誤' });
    }
});

// 2. [更新特定酒譜] PUT /api/admin/cocktails/:id
app.put('/api/admin/cocktails/:id', auth, adminAuth, async (req, res) => {
    try {
        const cocktailId = req.params.id; // 這是 MongoDB 的 _id

        // 使用 findByIdAndUpdate 更新，並設定 { new: true } 來回傳更新後的資料
        const updatedCocktail = await Cocktail.findByIdAndUpdate(
            cocktailId,
            req.body,
            { new: true, runValidators: true }
        );

        if (!updatedCocktail) {
            return res.status(404).json({ success: false, message: '找不到此特定酒譜' });
        }

        res.status(200).json({ success: true, message: '酒譜更新成功！', cocktail: updatedCocktail });
    } catch (error) {
        console.error("【更新酒譜】錯誤:", error);
        res.status(500).json({ success: false, message: '更新失敗，伺服器發生錯誤' });
    }
});

// 3. [刪除特定酒譜] DELETE /api/admin/cocktails/:id
app.delete('/api/admin/cocktails/:id', auth, adminAuth, async (req, res) => {
    try {
        const cocktailId = req.params.id; // 這是 MongoDB 的 _id
        const deletedCocktail = await Cocktail.findByIdAndDelete(cocktailId);

        if (!deletedCocktail) {
            return res.status(404).json({ success: false, message: '找不到此特定酒譜，可能已被刪除' });
        }

        res.status(200).json({ success: true, message: '酒譜已成功刪除！' });
    } catch (error) {
        console.error("【刪除酒譜】錯誤:", error);
        res.status(500).json({ success: false, message: '刪除失敗，伺服器發生錯誤' });
    }
});

// 4. [新增/更新食材] POST /api/admin/materials
app.post('/api/admin/materials', auth, adminAuth, async (req, res) => {
    try {
        const { name, brand, price, desc, stores, img } = req.body;
        if (!name) return res.status(400).json({ success: false, message: "請提供材料名稱" });

        let material = await Material.findOne({ name });
        if (material) {
            material.brand = brand !== undefined ? brand : material.brand;
            material.price = price !== undefined ? price : material.price;
            material.desc = desc !== undefined ? desc : material.desc;
            material.stores = stores !== undefined ? stores : material.stores;
            material.img = img !== undefined ? img : material.img;
        } else {
            material = new Material({ name, brand, price, desc, stores, img });
        }

        await material.save({ validateBeforeSave: false });
        res.status(200).json({ success: true, message: '材料更新成功！', material });
    } catch (error) {
        console.error("【更新材料】錯誤:", error);
        res.status(500).json({ success: false, message: '更新失敗，伺服器發生錯誤' });
    }
});


// ==========================================
// 💳 贊助系統 (Stripe 金流)
// ==========================================

// [產生 Stripe 結帳頁面] POST /api/create-checkout-session
// 1. 掛載 auth，只有登入會員才能贊助
// 2. 由於這裡在 /api/ 的範圍內，已經受到 limiter (15 分鐘 100 次) 的保護
app.post('/api/create-checkout-session', auth, async (req, res) => {
    try {
        const { amount } = req.body;

        console.log("👉 [Stripe] 收到前端請求的 amount:", amount);
        console.log("👉 [Stripe] amount 的型別是:", typeof amount);

        // --- 嚴格數值清洗 (Sanitization) ---
        // 1. 檢查是否為 Number 型別 (阻擋 String, Object, Boolean)
        if (typeof amount !== 'number') {
            console.error("❌ 金流錯誤: 型別不正確!");
            return res.status(400).json({ success: false, message: '金額格式錯誤：必須為數字型態' });
        }

        // 2. 檢查是否為 NaN 或 Infinity
        if (!Number.isFinite(amount) || Number.isNaN(amount)) {
            return res.status(400).json({ success: false, message: '金額數值異常' });
        }

        // 3. 阻擋小數點與科學記號 (必須是純浮點整數)
        if (!Number.isInteger(amount)) {
            return res.status(400).json({ success: false, message: '金額必須為整數，不支援小數點' });
        }

        // 4. 驗證範圍：地板 50，天花板 100,000，防止 Overflow
        if (amount < 50) {
            return res.status(400).json({ success: false, message: '贊助金額不得低於 NTD 50' });
        }
        if (amount > 100000) {
            return res.status(400).json({ success: false, message: '單筆贊助上限為 NTD 100,000' });
        }

        // --- 呼叫 Stripe API 建立結帳會話 ---
        // 注意：TWD 為零小數貨幣，所以 amount 傳 50 就是 50 元。
        const session = await stripe.checkout.sessions.create({
            payment_method_types: ['card'],
            line_items: [
                {
                    price_data: {
                        currency: 'twd',
                        product_data: {
                            name: '微醺圖書館 - 贊助支持',
                            description: '每一杯微醺，都是對我們最大的鼓勵。'
                        },
                        unit_amount: amount * 100
                    },
                    quantity: 1,
                },
            ],
            mode: 'payment',
            metadata: {
                userId: req.user._id.toString()
            },
            // 由於不知道具體部署網址，這裡以目前的來源 (req.headers.origin) 為主，並 fallback 到本地端
            success_url: `${req.headers.origin || 'http://localhost:5500'}?success=true`,
            cancel_url: `${req.headers.origin || 'http://localhost:5500'}?canceled=true`,
            customer_email: req.user.email // 帶入目前登入會員的 Email，可加快結帳速度
        });

        // 將結帳網址回傳給前端
        res.status(200).json({ success: true, url: session.url });

    } catch (error) {
        console.error("【Stripe 結帳】錯誤:", error.message);
        res.status(500).json({ success: false, message: '金流服務暫時無法使用，請稍後再試' });
    }
});


// 啟動伺服器
app.listen(port, () => {
    console.log(`後端伺服器運行中：http://localhost:${port}`);
});