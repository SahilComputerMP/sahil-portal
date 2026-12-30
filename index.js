require("dotenv").config();
console.log("STARTUP DEBUG: dotenv loaded");

const express = require("express");
const session = require("express-session");
const SupabaseSessionStore = require("./supabase-session-store");
const multer = require("multer");
const crypto = require("crypto");
const PDFDocument = require("pdfkit");
const fontkit = require("fontkit");
const QRCode = require("qrcode");
const { createClient } = require("@supabase/supabase-js");
console.log("STARTUP DEBUG: all modules loaded");


const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 10 * 1024 * 1024,
    files: 6
  },
  fileFilter: (req, file, cb) => {
    const allowed = [
      "image/jpeg",
      "image/png",
      "image/webp",
      "application/pdf"
    ];

    if (allowed.includes(file.mimetype)) {
      cb(null, true);
    } else {
      cb(new Error("केवल JPG, PNG, WEBP और PDF फाइल स्वीकार हैं।"));
    }
  }
});


const paymentProofUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024, files: 1 },
  fileFilter: (req, file, cb) => {
    const allowed = ["image/jpeg", "image/png", "image/webp"];
    if (allowed.includes(file.mimetype)) cb(null, true);
    else cb(new Error("केवल JPG, PNG और WEBP Screenshot स्वीकार हैं।"));
  }
});

const manualPanUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 2 * 1024 * 1024, files: 2 },
  fileFilter: (req, file, cb) => {
    const allowed = ["image/jpeg", "image/png"];
    if (allowed.includes(file.mimetype)) cb(null, true);
    else cb(new Error("फोटो और हस्ताक्षर केवल JPG या PNG में दें।"));
  }
});

console.log("STARTUP DEBUG: multer configured");
const app = express();
app.set("trust proxy", 1);
app.use(express.static("public"));

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_ANON_KEY
);

const supabaseAdmin = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY,
  { auth: { autoRefreshToken: false, persistSession: false } }
);

console.log("STARTUP DEBUG: supabase clients created");
app.set("view engine", "ejs");
app.use(express.urlencoded({ extended: true }));

app.use(session({
  store: new SupabaseSessionStore(supabaseAdmin),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production"
  }
}));

console.log("STARTUP DEBUG: session middleware configured");
function getUserClient(req) {
  return createClient(
    process.env.SUPABASE_URL,
    process.env.SUPABASE_ANON_KEY,
    {
      global: {
        headers: {
          Authorization: `Bearer ${req.session.user.accessToken}`
        }
      }
    }
  );
}


const sessionRefreshes = new Map();

function getAccessTokenExpiryMs(user) {
  const expiresAt = Number(user.expiresAt);
  if (Number.isFinite(expiresAt) && expiresAt > 0) {
    return expiresAt * 1000;
  }

  try {
    const payload = JSON.parse(
      Buffer.from(user.accessToken.split(".")[1], "base64url").toString("utf8")
    );
    return Number(payload.exp) * 1000 || 0;
  } catch {
    return 0;
  }
}

async function requireApprovedAdmin(req, res, next) {
  if (!req.session?.user || req.session.user.role !== "admin") {
    return res.redirect("/admin/login");
  }

  try {
    const { data: profile, error } = await supabaseAdmin
      .from("profiles")
      .select("role,status")
      .eq("id", req.session.user.id)
      .maybeSingle();

    if (error) {
      console.error("ADMIN AUTH CHECK ERROR:", error.message);
      return res.status(503).send("Admin सुरक्षा जाँच अभी उपलब्ध नहीं है।");
    }

    if (!profile || profile.role !== "admin" || profile.status !== "approved") {
      return res.status(403).send("Approved Admin की अनुमति आवश्यक है।");
    }

    return next();
  } catch (err) {
    console.error("ADMIN AUTH ERROR:", err.message);
    return res.status(503).send("Admin सुरक्षा जाँच पूरी नहीं हो पाई।");
  }
}


async function requireApprovedRetailer(req, res, next) {
  if (!req.session?.user || req.session.user.role !== "retailer") {
    return res.redirect("/retailer/login");
  }

  try {
    const { data: profile, error } = await supabaseAdmin
      .from("profiles")
      .select("role,status")
      .eq("id", req.session.user.id)
      .maybeSingle();

    if (error) {
      console.error("RETAILER AUTH CHECK ERROR:", error.message);
      return res.status(503).send("Retailer सुरक्षा जाँच अभी उपलब्ध नहीं है।");
    }

    if (!profile || profile.role !== "retailer" || profile.status !== "approved") {
      return res.status(403).send("आपका Retailer अकाउंट अभी Approved नहीं है।");
    }

    return next();
  } catch (err) {
    console.error("RETAILER AUTH ERROR:", err.message);
    return res.status(503).send("Retailer सुरक्षा जाँच पूरी नहीं हो पाई।");
  }
}

function saveSessionAsync(req) {
  return new Promise((resolve, reject) => {
    req.session.save((error) => {
      if (error) {
        error.code = "SESSION_SAVE_FAILED";
        return reject(error);
      }
      resolve();
    });
  });
}

app.use(async (req, res, next) => {
  const user = req.session && req.session.user;

  if (!user || !["admin", "retailer"].includes(user.role)) {
    return next();
  }

  if ([
    "/admin/login",
    "/retailer/login",
    "/admin/logout",
    "/retailer/logout"
  ].includes(req.path)) {
    return next();
  }

  const expiryMs = getAccessTokenExpiryMs(user);

  if (expiryMs && expiryMs - Date.now() > 120000) {
    return next();
  }

  const loginPath = user.role === "admin"
    ? "/admin/login"
    : "/retailer/login";

  if (!user.refreshToken) {
    if (expiryMs > Date.now()) return next();

    return req.session.destroy((error) => {
      if (error) return next(error);
      res.redirect(loginPath);
    });
  }

  const sid = req.sessionID;
  let refreshPromise = sessionRefreshes.get(sid);

  if (!refreshPromise) {
    refreshPromise = (async () => {
      const authClient = createClient(
        process.env.SUPABASE_URL,
        process.env.SUPABASE_ANON_KEY,
        {
          auth: {
            autoRefreshToken: false,
            persistSession: false
          }
        }
      );

      const { data, error } = await authClient.auth.refreshSession({
        refresh_token: user.refreshToken
      });

      if (error || !data.session) {
        throw error || new Error("Token refresh session नहीं मिला।");
      }

      const newSession = data.session;

      const refreshedUser = {
        ...user,
        accessToken: newSession.access_token,
        refreshToken: newSession.refresh_token,
        expiresAt: newSession.expires_at ||
          Math.floor(Date.now() / 1000 + Number(newSession.expires_in || 3600))
      };

      req.session.user = refreshedUser;
      await saveSessionAsync(req);

      return refreshedUser;
    })();

    sessionRefreshes.set(sid, refreshPromise);

    refreshPromise.finally(() => {
      if (sessionRefreshes.get(sid) === refreshPromise) {
        sessionRefreshes.delete(sid);
      }
    }).catch(() => {});
  }

  try {
    const refreshedUser = await refreshPromise;

    if (req.session.user.accessToken !== refreshedUser.accessToken) {
      req.session.user = refreshedUser;
      await saveSessionAsync(req);
    }

    return next();
  } catch (error) {
    console.error("SESSION TOKEN REFRESH ERROR:", error.message);

    if (error.code === "SESSION_SAVE_FAILED") {
      return res.status(503).send(
        "Session सुरक्षित नहीं हो पाया। कृपया थोड़ी देर बाद दोबारा कोशिश करें।"
      );
    }

    if (/invalid refresh token|already used/i.test(String(error.message || ""))) {
      const reloadError = await new Promise(resolve => {
        req.session.reload(err => resolve(err || null));
      });

      if (reloadError) {
        console.error("SESSION RELOAD ERROR:", reloadError.message);
        return res.status(503).send("Session जाँच नहीं हो पाया। कृपया दोबारा कोशिश करें।");
      }

      if (
        req.session.user &&
        req.session.user.refreshToken &&
        req.session.user.refreshToken !== user.refreshToken
      ) {
        return next();
      }

      return req.session.destroy(destroyError => {
        if (destroyError) return next(destroyError);

        res.clearCookie("connect.sid", {
          path: "/",
          httpOnly: true,
          sameSite: "lax",
          secure: process.env.NODE_ENV === "production"
        });

        return res.redirect(loginPath);
      });
    }

    if (expiryMs > Date.now()) {
      return next();
    }

    return res.status(503).send(
      "Session Token Refresh नहीं हो पाया। आपका Login सुरक्षित है। कृपया थोड़ी देर बाद दोबारा कोशिश करें।"
    );
  }
});


function verifyCsrfToken(req, res, next) {
  const expected = req.session?.csrfToken;
  const supplied = req.body?._csrf;

  if (typeof expected !== "string" || typeof supplied !== "string") {
    return res.status(403).send("सुरक्षा जाँच विफल। पेज Refresh करके दोबारा प्रयास करें।");
  }

  const a = Buffer.from(expected);
  const b = Buffer.from(supplied);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(403).send("सुरक्षा Token अमान्य है।");
  }

  next();
}

app.use((req, res, next) => {
  if (!req.session) return next();

  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString("hex");
  }

  res.locals.csrfToken = req.session.csrfToken;

  if (req.method !== "POST" || req.is("multipart/form-data")) {
    return next();
  }

  verifyCsrfToken(req, res, next);
});

app.get("/", (req, res) => {
  res.render("index");
});

app.get("/about", (req, res) => {
  res.render("about");
});

app.get("/privacy-policy", (req, res) => {
  res.render("privacy-policy");
});

app.get("/terms-and-conditions", (req, res) => {
  res.render("terms-and-conditions");
});

app.get("/disclaimer", (req, res) => {
  res.render("disclaimer");
});

app.get("/retailer/register", (req, res) => {
  res.render("retailer-register", { error: null, success: null });
});

app.post("/retailer/register", async (req, res) => {
  const { full_name, mobile, shop_name, address, email, password } = req.body;

  if (!/^[0-9]{10}$/.test(mobile) || !password || password.length < 8) {
    return res.status(400).render("retailer-register", {
      error: "सही 10 अंकों का मोबाइल नंबर और कम से कम 8 अक्षर का Password डालें।",
      success: null
    });
  }

  try {
    const { data, error } = await supabase.auth.signUp({
      email,
      password,
      options: {
        data: { full_name, mobile, shop_name, address }
      }
    });

    if (error) {
      return res.status(400).render("retailer-register", {
        error: error.message,
        success: null
      });
    }

    res.render("retailer-register", {
      error: null,
      success: data.session
        ? "Registration सफल!"
        : "Registration सफल! Email confirmation पूरा करने के बाद Login करें।"
    });
  } catch (err) {
    res.status(500).render("retailer-register", {
      error: "अभी Registration नहीं हो पाया। दोबारा कोशिश करें।",
      success: null
    });
  }
});

// Retailer Login
app.get("/retailer/login", (req, res) => {
  if (req.session.user && req.session.user.role === "retailer") {
    return res.redirect("/retailer/dashboard");
  }
  res.render("retailer-login", { error: null });
});

app.post("/retailer/login", async (req, res) => {
  const login = (req.body.login || "").trim();
  const password = req.body.password || "";

  try {
    let email = login;

    if (!login.includes("@")) {
      const mobile = login.replace(/\D/g, "");

      if (!/^[0-9]{10}$/.test(mobile)) {
        return res.status(400).render("retailer-login", {
          error: "सही 10 अंकों का मोबाइल नंबर डालें।"
        });
      }

      const { data: found, error: lookupError } = await supabaseAdmin
        .from("profiles")
        .select("id,mobile,role,status")
        .eq("mobile", mobile)
        .maybeSingle();

      if (lookupError || !found) {
        return res.status(401).render("retailer-login", {
          error: "इस मोबाइल नंबर से Retailer अकाउंट नहीं मिला।"
        });
      }

      if (found.role !== "retailer" || found.status !== "approved") {
        return res.status(403).render("retailer-login", {
          error: "आपका Retailer अकाउंट अभी Approved नहीं है। Admin से संपर्क करें।"
        });
      }

      const { data: userData, error: userError } =
        await supabaseAdmin.auth.admin.getUserById(found.id);

      if (userError || !userData.user || !userData.user.email) {
        return res.status(401).render("retailer-login", {
          error: "अकाउंट की Email नहीं मिल पाई।"
        });
      }

      email = userData.user.email;
    }

    const { data, error } = await supabase.auth.signInWithPassword({
      email,
      password
    });

    if (error || !data.session) {
      return res.status(401).render("retailer-login", {
        error: "Password गलत है या Email की पुष्टि बाकी है।"
      });
    }

    const { data: profile, error: profileError } = await supabaseAdmin
      .from("profiles")
      .select("id,role,status")
      .eq("id", data.user.id)
      .maybeSingle();

    if (profileError || !profile || profile.role !== "retailer") {
      return res.status(403).render("retailer-login", {
        error: "यह Approved Retailer अकाउंट नहीं है।"
      });
    }

    if (profile.status !== "approved") {
      return res.status(403).render("retailer-login", {
        error: "आपका Retailer अकाउंट अभी Approved नहीं है। Admin से संपर्क करें।"
      });
    }

    req.session.regenerate((regenError) => {
      if (regenError) {
        console.error("RETAILER SESSION REGENERATE ERROR:", regenError);
        return res.status(500).send("नई Login session नहीं बन पाई।");
      }

      req.session.user = {
        id: data.user.id,
        email: data.user.email,
        accessToken: data.session.access_token,
        refreshToken: data.session.refresh_token,
        expiresAt: data.session.expires_at,
        role: "retailer"
      };

      req.session.save((saveError) => {
        if (saveError) {
          console.error("RETAILER SESSION SAVE ERROR:", saveError);
          return res.status(500).send("Login session save नहीं हो पाया।");
        }
        res.redirect("/retailer/dashboard");
      });
    });
  } catch (err) {
    console.error("Retailer login error:", err.message);
    res.status(500).render("retailer-login", {
      error: "Login में समस्या आई। Termux का error जाँचें।"
    });
  }
});



// Retailer Forgot Password
app.get("/retailer/forgot-password", (req, res) => {
  res.render("forgot-password", { error: null, success: null });
});

app.post("/retailer/forgot-password", async (req, res) => {
  const email = (req.body.email || "").trim().toLowerCase();

  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).render("forgot-password", {
      error: "कृपया सही Email ID लिखें।",
      success: null
    });
  }

  try {
    const redirectTo = "https://sahil-portal.onrender.com/retailer/reset-password";

    const { error } = await supabase.auth.resetPasswordForEmail(email, {
      redirectTo
    });

    if (error) {
      console.error("PASSWORD RESET EMAIL ERROR:", error.message);
    }

    return res.render("forgot-password", {
      error: null,
      success: "यदि इस Email ID पर अकाउंट है, तो Password Reset Link भेज दिया गया है। अपना Inbox और Spam Folder जाँचें।"
    });
  } catch (err) {
    console.error("FORGOT PASSWORD ERROR:", err.message);
    return res.status(500).render("forgot-password", {
      error: "अभी ईमेल नहीं भेजा जा सका। थोड़ी देर बाद कोशिश करें।",
      success: null
    });
  }
});

// Retailer Reset Password Page
app.get("/retailer/reset-password", (req, res) => {
  res.render("reset-password", {
    supabaseUrl: process.env.SUPABASE_URL,
    supabaseAnonKey: process.env.SUPABASE_ANON_KEY
  });
});

// Retailer Add Money Request with Payment Screenshot
app.post(
  "/retailer/wallet/request",
  requireApprovedRetailer,
  (req, res, next) => {
    paymentProofUpload.single("payment_screenshot")(req, res, (err) => {
      if (err) {
        console.error("PAYMENT SCREENSHOT ERROR:", err.message);
        return res.redirect("/retailer/dashboard?wallet=upload-error");
      }
      verifyCsrfToken(req, res, next);
    });
  },
  async (req, res) => {
    const amount = Number(req.body.amount);
        const file = req.file;

    if (!Number.isFinite(amount) || amount < 1 || amount > 100000 || !file) {
      return res.redirect("/retailer/dashboard?wallet=invalid");
    }

    let uploadedPath = null;

    try {
      const retailerId = req.session.user.id;
      const extension = {
        "image/jpeg": ".jpg",
        "image/png": ".png",
        "image/webp": ".webp"
      }[file.mimetype];

      if (!extension) {
        return res.redirect("/retailer/dashboard?wallet=upload-error");
      }

      uploadedPath = `${retailerId}/payment-proofs/${crypto.randomUUID()}${extension}`;

      const { error: storageError } = await supabaseAdmin.storage
        .from("service-documents")
        .upload(uploadedPath, file.buffer, {
          contentType: file.mimetype,
          upsert: false
        });

      if (storageError) throw storageError;

      const userClient = getUserClient(req);
      const { error } = await userClient
        .from("wallet_transactions")
        .insert({
          retailer_id: retailerId,
          amount,
          type: "add_money",
          status: "pending",
          payment_method: "Paytm QR",
          reference: "Paytm QR Payment",
          payment_proof_path: uploadedPath
        });

      if (error) throw error;

      return res.redirect("/retailer/dashboard?wallet=success");
    } catch (err) {
      console.error("WALLET REQUEST ERROR:", err);
      if (uploadedPath) {
        await supabaseAdmin.storage.from("service-documents").remove([uploadedPath]);
      }
      return res.redirect("/retailer/dashboard?wallet=error");
    }
  }
);


// Admin: View Wallet Payment Screenshot
app.get("/admin/wallet/:id/payment-proof", requireApprovedAdmin, async (req, res) => {

  try {
    const { data: tx, error } = await supabaseAdmin
      .from("wallet_transactions")
      .select("payment_proof_path,type")
      .eq("id", req.params.id)
      .single();

    if (error || !tx || tx.type !== "add_money" || !tx.payment_proof_path) {
      return res.status(404).send("Payment Screenshot नहीं मिला।");
    }

    const { data, error: urlError } = await supabaseAdmin.storage
      .from("service-documents")
      .createSignedUrl(tx.payment_proof_path, 60);

    if (urlError || !data?.signedUrl) {
      return res.status(500).send("Screenshot खोलने में समस्या हुई।");
    }

    return res.redirect(data.signedUrl);
  } catch (err) {
    console.error("PAYMENT PROOF VIEW ERROR:", err);
    return res.status(500).send("Server Error");
  }
});

// Retailer Service Order - Service Specific Forms
app.post(
  "/retailer/services/:id/order",
  (req, res, next) => {
    if (["d2f3a34f-5312-43be-a90b-dff2b0534b19", "1cdf709b-7c56-402d-9be5-46e85375a079"].includes(req.params.id)) {
      console.log("PAN ORDER TRACE: request received");
    }
    next();
  },
  requireApprovedRetailer,
  (req, res, next) => {
    upload.array("documents", 6)(req, res, (err) => {
      if (err) {
        console.error("DOCUMENT UPLOAD ERROR:", err.message);
        return res.redirect("/retailer/dashboard?order=upload-error");
      }
      if (["d2f3a34f-5312-43be-a90b-dff2b0534b19", "1cdf709b-7c56-402d-9be5-46e85375a079"].includes(req.params.id)) {
        console.log("PAN ORDER TRACE: upload completed; files=" + (req.files?.length || 0));
      }
      verifyCsrfToken(req, res, next);
    });
  },
  async (req, res) => {
    if (!req.session.user || req.session.user.role !== "retailer") {
      return res.redirect("/retailer/login");
    }

    const files = req.files || [];
    const uploadedPaths = [];

    try {
      const { data: service, error: serviceError } = await supabaseAdmin
        .from("services")
        .select("id,name,price,is_active")
        .eq("id", req.params.id)
        .maybeSingle();

      if (serviceError || !service || !service.is_active) {
        return res.redirect("/retailer/dashboard?order=service-error");
      }

      if (service.name === "Aadhaar to PAN Find") {
        const aadhaarNumber = String(req.body.aadhaar_number || "").trim();

        if (
          !/^[0-9]{12}$/.test(aadhaarNumber) ||
          req.body.customer_consent !== "yes" ||
          files.length !== 0
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        const userClient = getUserClient(req);
        const { error: aadhaarOrderError } = await userClient.rpc(
          "place_aadhaar_pan_order",
          {
            p_service_id: service.id,
            p_aadhaar: aadhaarNumber,
            p_consent: true
          }
        );

        if (aadhaarOrderError) {
          console.error("AADHAAR PAN ORDER ERROR:", aadhaarOrderError.message);
          return res.redirect("/retailer/dashboard?order=error");
        }

        return res.redirect("/retailer/dashboard?order=success");
      }

      let customerName = (req.body.customer_name || "").trim();
      let customerMobile = (req.body.customer_mobile || "").trim();
      let customerDetails = (req.body.customer_details || "").trim();
      let panApplication = null;

      if (["Minor PAN Application", "Major PAN Application"].includes(service.name)) {
        const fatherName = String(req.body.father_name || "").trim();
        const motherName = String(req.body.mother_name || "").trim();
        const dob = String(req.body.dob || "").trim();
        const gender = String(req.body.gender || "").trim();
        const aadhaar = String(req.body.aadhaar_number || "").trim();

        const dobMatch = dob.match(/^(\d{4})-(\d{2})-(\d{2})$/);
        let validDob = false;
        let age = -1;

        if (dobMatch) {
          const year = Number(dobMatch[1]);
          const month = Number(dobMatch[2]);
          const day = Number(dobMatch[3]);
          const date = new Date(Date.UTC(year, month - 1, day));
          validDob =
            date.getUTCFullYear() === year &&
            date.getUTCMonth() === month - 1 &&
            date.getUTCDate() === day &&
            date <= new Date();

          if (validDob) {
            const today = new Date();
            age = today.getUTCFullYear() - year;
            if (
              today.getUTCMonth() < month - 1 ||
              (today.getUTCMonth() === month - 1 && today.getUTCDate() < day)
            ) age--;
          }
        }

        const isMinor = service.name === "Minor PAN Application";

        const panValidationFailures = {
          customerName: !customerName || customerName.length > 100,
          fatherName: !fatherName || fatherName.length > 100,
          motherName: !motherName || motherName.length > 100,
          mobile: !/^[0-9]{10}$/.test(customerMobile),
          dob: !validDob,
          age: isMinor ? age >= 18 : age < 18,
          gender: !["Male", "Female", "Other"].includes(gender),
          aadhaar: !/^[0-9]{12}$/.test(aadhaar),
          consent: req.body.customer_consent !== "yes",
          fileCount: files.length !== 5,
          fileType: files.some(file =>
            !["image/jpeg", "image/png", "image/webp", "application/pdf"].includes(file.mimetype)
          )
        };
        console.log("PAN VALIDATION CHECK:", JSON.stringify(panValidationFailures));

        if (
          !customerName || customerName.length > 100 ||
          !fatherName || fatherName.length > 100 ||
          !motherName || motherName.length > 100 ||
          !/^[0-9]{10}$/.test(customerMobile) ||
          !validDob ||
          (isMinor ? age >= 18 : age < 18) ||
          !["Male", "Female", "Other"].includes(gender) ||
          !/^[0-9]{12}$/.test(aadhaar) ||
          req.body.customer_consent !== "yes" ||
          files.length !== 5 ||
          files.some(file =>
            !["image/jpeg", "image/png", "image/webp", "application/pdf"].includes(file.mimetype)
          )
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        panApplication = {
          fatherName,
          motherName,
          dob,
          gender,
          aadhaar
        };
        customerDetails = "";
      } else if (service.name === "Learning Licence Exam") {
        const applicationNumber = (req.body.application_number || "").trim();
        const dob = (req.body.date_of_birth || "").trim();
        const learningState = (req.body.learning_state || "").trim();
        const extraDetails = (req.body.customer_details || "").trim();
        const dobParts = dob.split("-").map(Number);
        const dobDate = new Date(Date.UTC(dobParts[0], dobParts[1] - 1, dobParts[2]));
        const validDob =
          /^\d{4}-\d{2}-\d{2}$/.test(dob) &&
          dobParts.length === 3 &&
          dobDate.getUTCFullYear() === dobParts[0] &&
          dobDate.getUTCMonth() === dobParts[1] - 1 &&
          dobDate.getUTCDate() === dobParts[2] &&
          dob <= new Date().toISOString().slice(0, 10);

        if (
          !/^[A-Za-z0-9/-]{1,50}$/.test(applicationNumber) ||
          !validDob ||
          !learningState ||
          learningState.length > 60 ||
          extraDetails.length > 2000 ||
          req.body.customer_consent !== "yes" ||
          files.length !== 0
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        customerName = "";
        customerMobile = "";
        customerDetails =
          "Application Number: " + applicationNumber +
          "\nDate of Birth: " + dob +
          "\nState: " + learningState +
          "\nCustomer consent: Yes" +
          (extraDetails ? "\nAdditional Information: " + extraDetails : "");
      } else if (service.name === "Ayushman Card Approval") {
        if (
          !customerName ||
          !/^[0-9]{10}$/.test(customerMobile) ||
          files.length !== 2 ||
          files.some(file => !["image/jpeg", "image/png", "image/webp"].includes(file.mimetype))
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }
        customerDetails = "Expected processing time: 10 minutes to 1 hour";
      } else if (service.name === "Ayushman Card Delete") {
        if (
          !customerName ||
          !/^[0-9]{10}$/.test(customerMobile) ||
          files.length !== 2 ||
          files.some(file => !["image/jpeg", "image/png", "image/webp"].includes(file.mimetype))
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }
        customerDetails = "Ayushman Card deletion request. Subject to beneficiary consent and authorized government process.";
      } else if (service.name.includes("PAN Card New Apply Without OTP")) {
        const fatherName = (req.body.father_name || "").trim();
        const dob = (req.body.date_of_birth || "").trim();
        const extraDetails = (req.body.customer_details || "").trim();

        const dobParts = dob.split("-").map(Number);
        const dobDate = new Date(Date.UTC(dobParts[0], dobParts[1] - 1, dobParts[2]));
        const validDob =
          /^\d{4}-\d{2}-\d{2}$/.test(dob) &&
          dobParts.length === 3 &&
          dobDate.getUTCFullYear() === dobParts[0] &&
          dobDate.getUTCMonth() === dobParts[1] - 1 &&
          dobDate.getUTCDate() === dobParts[2] &&
          dob <= new Date().toISOString().slice(0, 10);

        if (
          !customerName ||
          !/^[0-9]{10}$/.test(customerMobile) ||
          !fatherName ||
          fatherName.length > 100 ||
          !validDob ||
          files.length !== 5 ||
          files.slice(0, 3).some(f =>
            !["image/jpeg", "image/png", "image/webp", "application/pdf"].includes(f.mimetype)
          ) ||
          files.slice(3, 5).some(f =>
            !["image/jpeg", "image/png", "image/webp", "application/pdf"].includes(f.mimetype)
          )
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        customerDetails =
          "Father Name: " + fatherName +
          "\nDate of Birth: " + dob +
          (extraDetails ? "\nOther Details: " + extraDetails : "");

      } else if (
        service.name === "Aadhaar Assistance - Madhya Pradesh" ||
        service.name === "Aadhaar Assistance - Other States"
      ) {
        const aadhaarState = service.name === "Aadhaar Assistance - Madhya Pradesh"
          ? "Madhya Pradesh"
          : (req.body.aadhaar_state || "").trim();

        if (
          !customerName ||
          customerName.length > 100 ||
          !/^[0-9]{10}$/.test(customerMobile) ||
          !aadhaarState ||
          aadhaarState.length > 60 ||
          req.body.customer_consent !== "yes" ||
          files.length !== 0
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        customerDetails =
          "Service Region: " + aadhaarState +
          "\nCustomer consent: Yes" +
          (customerDetails ? "\nOther Details: " + customerDetails.slice(0, 1000) : "");

      } else if (service.name === "RC PDF Download") {
        const vehicleNumber = (req.body.vehicle_number || "").replace(/[\s-]/g, "").toUpperCase();
        const chipType = (req.body.chip_type || "").trim();
        const validVehicleNumber = /^(?:[A-Z]{2}[0-9]{1,2}[A-Z]{0,3}[0-9]{1,4}|[0-9]{2}BH[0-9]{4})$/.test(vehicleNumber);
        if (!validVehicleNumber || chipType !== "smart_card" || files.length !== 0) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }
        customerName = "";
        customerMobile = "";
        customerDetails = "Vehicle Number: " + vehicleNumber + "\\nChip Type: Chip (Smart Card)";

      } else if (service.name === "Voter ID PDF Download") {
        const epic = (req.body.epic_number || "").trim();

        if (!/^[A-Za-z0-9/]{1,30}$/.test(epic) || files.length > 0) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        customerName = "";
        customerMobile = "";
        customerDetails = "EPIC Number: " + epic;

      } else if (service.name === "Voter ID Mobile Number Link") {
        const epic = (req.body.epic_number || "").trim();
        const newMobile = (req.body.new_mobile_number || "").trim();

        if (
          !/^[A-Za-z0-9/]{1,30}$/.test(epic) ||
          !/^[0-9]{10}$/.test(newMobile) ||
          files.length > 0
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        customerName = "";
        customerMobile = newMobile;
        customerDetails = "EPIC Number: " + epic;

      } else if (service.name === "E-Shram PDF Download") {
        const aadhaar = (req.body.eshram_aadhaar || "").trim();
        const dob = (req.body.eshram_dob || "").trim();
        const match = dob.match(/^(\d{2})\/(\d{2})\/(\d{4})$/);
        let validDob = false;
        if (match) {
          const day = Number(match[1]);
          const month = Number(match[2]);
          const year = Number(match[3]);
          const date = new Date(Date.UTC(year, month - 1, day));
          validDob =
            date.getUTCFullYear() === year &&
            date.getUTCMonth() === month - 1 &&
            date.getUTCDate() === day &&
            date <= new Date();
        }
        if (!/^[0-9]{12}$/.test(aadhaar) || !validDob || files.length !== 0) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }
        customerName = "";
        customerMobile = "";
        customerDetails = "Aadhaar Number: " + aadhaar + "\nDate of Birth: " + dob;
      } else if (service.name === "E-Shram Mobile Update") {
        const aadhaar = (req.body.eshram_mobile_aadhaar || "").trim();
        const dob = (req.body.eshram_mobile_dob || "").trim();
        const newMobile = (req.body.eshram_new_mobile || "").trim();
        const match = dob.match(/^(\d{2})-(\d{2})-(\d{4})$/);
        let validDob = false;
        if (match) {
          const day = Number(match[1]);
          const month = Number(match[2]);
          const year = Number(match[3]);
          const date = new Date(Date.UTC(year, month - 1, day));
          validDob = date.getUTCFullYear() === year &&
            date.getUTCMonth() === month - 1 &&
            date.getUTCDate() === day &&
            date <= new Date();
        }
        if (!/^[0-9]{12}$/.test(aadhaar) || !validDob ||
            !/^[0-9]{10}$/.test(newMobile) || files.length !== 0) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }
        customerName = "";
        customerMobile = newMobile;
        customerDetails = "Aadhaar Number: " + aadhaar +
          "\nDate of Birth: " + dob +
          "\nNew Mobile Number: " + newMobile;
      } else if (["विवाह पंजीयन", "Single Married Vivah Panjiyan", "Dual Married Vivah Panjiyan"].includes(service.name)) {
        const husbandName = (req.body.husband_name || "").trim();
        const husbandMemberId = (req.body.husband_member_id || "").trim();
        const husbandDob = (req.body.husband_dob || "").trim();
        const wifeName = (req.body.wife_name || "").trim();
        const wifeMemberId = (req.body.wife_member_id || "").trim();
        const wifeDob = (req.body.wife_dob || "").trim();

        const validDate = (value) => {
          if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
          const date = new Date(value + "T00:00:00Z");
          return !Number.isNaN(date.getTime()) &&
            date.toISOString().slice(0, 10) === value &&
            value <= new Date().toISOString().slice(0, 10);
        };

        const ageOnToday = (value) => {
          const dob = new Date(value + "T00:00:00Z");
          const today = new Date();
          let age = today.getUTCFullYear() - dob.getUTCFullYear();
          if (
            today.getUTCMonth() < dob.getUTCMonth() ||
            (today.getUTCMonth() === dob.getUTCMonth() &&
             today.getUTCDate() < dob.getUTCDate())
          ) age--;
          return age;
        };

        if (
          !husbandName || husbandName.length > 100 ||
          !husbandMemberId || husbandMemberId.length > 50 ||
          !validDate(husbandDob) || ageOnToday(husbandDob) < 21 ||
          !wifeName || wifeName.length > 100 ||
          !wifeMemberId || wifeMemberId.length > 50 ||
          !validDate(wifeDob) || ageOnToday(wifeDob) < 18 ||
          !/^[0-9]{10}$/.test(customerMobile) ||
          req.body.customer_consent !== "yes" ||
          (service.name === "Single Married Vivah Panjiyan" &&
            !["husband", "wife"].includes((req.body.previous_marriage_person || "").trim())) ||
          files.length > 2 || (service.name !== "विवाह पंजीयन" && files.length !== 2)
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        customerName = husbandName;
        customerDetails =
          "Husband Name: " + husbandName +
          "\nHusband Member ID: " + husbandMemberId +
          "\nHusband DOB: " + husbandDob +
          "\nWife Name: " + wifeName +
          "\nWife Member ID: " + wifeMemberId +
          "\nWife DOB: " + wifeDob +
          "\nCustomer consent: Yes" +
          (service.name === "Single Married Vivah Panjiyan"
            ? "\nPrevious marriage: " + (req.body.previous_marriage_person === "husband" ? "Husband" : "Wife")
            : service.name === "Dual Married Vivah Panjiyan"
              ? "\nPrevious marriage: Both husband and wife"
              : "");

      } else if (service.name.toLowerCase() === "food license") {
        const foodEmail = (req.body.food_email || "").trim().toLowerCase();
        const foodFirmName = (req.body.food_firm_name || "").trim();
        const foodBusinessType = (req.body.food_business_type || "").trim();
        const foodBusinessAddress = (req.body.food_business_address || "").trim();
        const foodValidity = (req.body.food_validity || "").trim();

        const allowedBusinessTypes = [
          "किराना / राशन दुकान",
          "चाय / होटल",
          "बेकरी",
          "मसाला व्यापार",
          "चिकन / मटन",
          "रेस्टोरेंट",
          "अन्य व्यापार"
        ];

        const allowedDocumentTypes = [
          "image/jpeg",
          "image/png",
          "image/webp",
          "application/pdf"
        ];
        const allowedPhotoTypes = [
          "image/jpeg",
          "image/png",
          "image/webp"
        ];

        if (
          !customerName || customerName.length > 100 ||
          !/^[0-9]{10}$/.test(customerMobile) ||
          !foodEmail || foodEmail.length > 150 ||
          !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(foodEmail) ||
          !foodFirmName || foodFirmName.length > 150 ||
          !allowedBusinessTypes.includes(foodBusinessType) ||
          !foodBusinessAddress || foodBusinessAddress.length > 500 ||
          !["1", "5"].includes(foodValidity) ||
          req.body.customer_consent !== "yes" ||
          files.length !== 4 ||
          files.slice(0, 3).some(f => !allowedDocumentTypes.includes(f.mimetype)) ||
          !allowedPhotoTypes.includes(files[3].mimetype)
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        customerDetails =
          "Validity: " + (foodValidity === "1" ? "1 Year" : "5 Years") +
          "\nBusiness Type: " + foodBusinessType +
          "\nEmail: " + foodEmail +
          "\nFirm Name: " + foodFirmName +
          "\nFirm Address: " + foodBusinessAddress +
          "\nCustomer consent: Yes";

      } else if (service.name === "Ayushman Card Download All State") {
        const searchType = String(req.body.ayushman_search_type || "").trim();
        const searchValue = String(req.body.ayushman_search_value || "").trim();
        const ayushmanState = String(req.body.ayushman_state || "").trim();

        const allowedStates = [
          "Andhra Pradesh", "Arunachal Pradesh", "Assam", "Bihar",
          "Chhattisgarh", "Goa", "Gujarat", "Haryana", "Himachal Pradesh",
          "Jharkhand", "Karnataka", "Kerala", "Madhya Pradesh",
          "Maharashtra", "Manipur", "Meghalaya", "Mizoram", "Nagaland",
          "Odisha", "Punjab", "Rajasthan", "Sikkim", "Tamil Nadu",
          "Telangana", "Tripura", "Uttar Pradesh", "Uttarakhand",
          "West Bengal", "Andaman and Nicobar Islands", "Chandigarh",
          "Dadra and Nagar Haveli and Daman and Diu", "Delhi",
          "Jammu and Kashmir", "Ladakh", "Lakshadweep", "Puducherry"
        ];

        const searchRules = {
          "Aadhaar Number": /^[0-9]{12}$/,
          "PM-JAY ID / Card No": /^[A-Za-z0-9/-]{3,40}$/,
          "Ration Card Number": /^[A-Za-z0-9/-]{4,30}$/,
          "ABHA ID": /^[0-9]{14}$/,
          "Mobile Number": /^[0-9]{10}$/
        };

        if (
          !Object.prototype.hasOwnProperty.call(searchRules, searchType) ||
          !searchRules[searchType].test(searchValue) ||
          !allowedStates.includes(ayushmanState) ||
          req.body.customer_consent !== "yes" ||
          files.length !== 0
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        customerName = "";
        customerMobile = "";
        customerDetails =
          "Request Type: Ayushman Card Download" +
          "\nSearch Type: " + searchType +
          "\nSearch Value: " + searchValue +
          "\nState: " + ayushmanState +
          "\nCustomer consent: Yes";

      } else if (service.name === "Ration to Aadhaar Find") {
        const rationNumber = String(req.body.ration_number || "").trim();
        const rationState = String(req.body.ration_state || "").trim();

        const allowedStates = [
          "Andhra Pradesh", "Arunachal Pradesh", "Assam", "Bihar",
          "Chhattisgarh", "Goa", "Gujarat", "Haryana", "Himachal Pradesh",
          "Jharkhand", "Karnataka", "Kerala", "Madhya Pradesh",
          "Maharashtra", "Manipur", "Meghalaya", "Mizoram", "Nagaland",
          "Odisha", "Punjab", "Rajasthan", "Sikkim", "Tamil Nadu",
          "Telangana", "Tripura", "Uttar Pradesh", "Uttarakhand",
          "West Bengal", "Andaman and Nicobar Islands", "Chandigarh",
          "Dadra and Nagar Haveli and Daman and Diu", "Delhi",
          "Jammu and Kashmir", "Ladakh", "Lakshadweep", "Puducherry"
        ];

        if (
          !/^[A-Za-z0-9/-]{4,30}$/.test(rationNumber) ||
          !allowedStates.includes(rationState) ||
          req.body.customer_consent !== "yes" ||
          files.length !== 0
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        customerName = "";
        customerMobile = "";
        customerDetails =
          "Request Type: Authorized Ration Card Aadhaar Link Check" +
          "\nRation Card Number: " + rationNumber +
          "\nState: " + rationState +
          "\nCustomer consent: Yes";

      } else if (service.name === "Birth / Death Certificate PDF Download") {
        const certificateType = String(req.body.certificate_type || "").trim();
        const certificateName = String(req.body.certificate_name || "").trim();
        const registrationNumber = String(req.body.registration_number || "").trim();
        const certificateDate = String(req.body.certificate_date || "").trim();
        const certificateState = String(req.body.certificate_state || "").trim();

        const dateParts = certificateDate.split("-").map(Number);
        const parsedDate = new Date(Date.UTC(dateParts[0], dateParts[1] - 1, dateParts[2]));
        const validDate =
          /^\d{4}-\d{2}-\d{2}$/.test(certificateDate) &&
          dateParts.length === 3 &&
          parsedDate.getUTCFullYear() === dateParts[0] &&
          parsedDate.getUTCMonth() === dateParts[1] - 1 &&
          parsedDate.getUTCDate() === dateParts[2] &&
          certificateDate <= new Date().toISOString().slice(0, 10);

        const allowedStates = [
          "Andhra Pradesh", "Arunachal Pradesh", "Assam", "Bihar",
          "Chhattisgarh", "Goa", "Gujarat", "Haryana", "Himachal Pradesh",
          "Jharkhand", "Karnataka", "Kerala", "Madhya Pradesh",
          "Maharashtra", "Manipur", "Meghalaya", "Mizoram", "Nagaland",
          "Odisha", "Punjab", "Rajasthan", "Sikkim", "Tamil Nadu",
          "Telangana", "Tripura", "Uttar Pradesh", "Uttarakhand",
          "West Bengal", "Andaman and Nicobar Islands", "Chandigarh",
          "Dadra and Nagar Haveli and Daman and Diu", "Delhi",
          "Jammu and Kashmir", "Ladakh", "Lakshadweep", "Puducherry"
        ];

        if (
          !["Birth", "Death"].includes(certificateType) ||
          !certificateName ||
          certificateName.length > 100 ||
          !/^[A-Za-z0-9/-]{3,40}$/.test(registrationNumber) ||
          !validDate ||
          !allowedStates.includes(certificateState) ||
          req.body.customer_consent !== "yes" ||
          files.length !== 0
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        customerName = "";
        customerMobile = "";
        customerDetails =
          "Request Type: Authorized " + certificateType + " Certificate PDF" +
          "\nName: " + certificateName +
          "\nRegistration Number: " + registrationNumber +
          "\n" + (certificateType === "Birth" ? "Birth Date: " : "Death Date: ") + certificateDate +
          "\nState: " + certificateState +
          "\nCustomer consent: Yes";

      } else if (service.name === "PAN to Aadhaar Find") {
        const panNumber = String(req.body.pan_number || "").trim().toUpperCase();

        if (
          !/^[A-Z]{5}[0-9]{4}[A-Z]$/.test(panNumber) ||
          req.body.customer_consent !== "yes" ||
          files.length !== 0
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        customerName = "";
        customerMobile = "";
        customerDetails =
          "Request Type: PAN-Aadhaar Link Status Check" +
          "\nPAN Number: " + panNumber +
          "\nCustomer consent: Yes";

      } else if (service.name === "Mobile Number Information") {
        const mobileNumber = String(req.body.mobile_number || "").trim();

        if (
          !/^[0-9]{10}$/.test(mobileNumber) ||
          req.body.customer_consent !== "yes" ||
          files.length !== 0
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }

        customerName = "";
        customerMobile = "";
        customerDetails =
          "Request Type: Authorized Mobile Number Information" +
          "\nMobile Number: " + mobileNumber +
          "\nInformation Scope: Operator, telecom circle and number validity only, where lawfully available" +
          "\nCustomer consent: Yes";

      } else {
        if (
          !customerName ||
          !/^[0-9]{10}$/.test(customerMobile) ||
          files.length === 0
        ) {
          return res.redirect("/retailer/dashboard?order=details-error");
        }
      }

      const retailerId = req.session.user.id;
      const documents = [];
      const panDocumentLabels = [
        "Aadhaar Card Front",
        "Aadhaar Card Back",
        "Date of Birth Proof",
        "Passport Size Photo",
        "Signature"
      ];
      const panApplicationDocumentLabels = [
        "Aadhaar Front",
        "Aadhaar Back",
        "Date of Birth Proof",
        "Passport Size Photo",
        "Signature"
      ];

      for (const [fileIndex, file] of files.entries()) {
        const extension = {
          "image/jpeg": ".jpg",
          "image/png": ".png",
          "image/webp": ".webp",
          "application/pdf": ".pdf"
        }[file.mimetype];

        if (!extension) {
          throw new Error("Unsupported document type");
        }

        const path = `${retailerId}/${crypto.randomUUID()}${extension}`;

        const { error: storageError } = await supabaseAdmin.storage
          .from("service-documents")
          .upload(path, file.buffer, {
            contentType: file.mimetype,
            upsert: false
          });

        if (storageError) throw storageError;

        uploadedPaths.push(path);
        documents.push({
          path,
          name: service.name.toLowerCase() === "food license"
            ? `${["Aadhaar Card", "PAN Card", "Business Address Proof", "Passport Size Photo"][fileIndex]} - ${file.originalname}`
            : service.name === "Ayushman Card Approval"
            ? `${fileIndex === 0 ? "Pending Ayushman Status Screenshot" : "Aadhaar Card Photo"} - ${file.originalname}`
            : service.name === "Ayushman Card Delete"
              ? `${fileIndex === 0 ? "Active Ayushman Card Screenshot" : "Aadhaar Card Photo"} - ${file.originalname}`
            : ["विवाह पंजीयन", "Single Married Vivah Panjiyan", "Dual Married Vivah Panjiyan"].includes(service.name)
            ? `${fileIndex === 0 ? "Husband KYC" : "Wife KYC"} - ${file.originalname}`
            : service.name.includes("PAN Card New Apply Without OTP")
              ? `${panDocumentLabels[fileIndex] || "PAN Document"} - ${file.originalname}`
              : ["Minor PAN Application", "Major PAN Application"].includes(service.name)
                ? panApplicationDocumentLabels[fileIndex] || "PAN Document"
                : file.originalname,
          type: file.mimetype
        });
      }

      const userClient = getUserClient(req);
      let orderError = null;

      if (panApplication) {
        const { error } = await userClient.rpc("place_pan_application_order", {
          p_service_id: service.id,
          p_customer_name: customerName,
          p_customer_mobile: customerMobile,
          p_father_name: panApplication.fatherName,
          p_mother_name: panApplication.motherName,
          p_dob: panApplication.dob,
          p_gender: panApplication.gender,
          p_aadhaar: panApplication.aadhaar,
          p_consent: true,
          p_documents: documents
        });
        orderError = error;
        console.log("PAN ORDER TRACE: RPC " + (error ? "failed" : "succeeded") +
          (error?.code ? "; code=" + error.code : ""));
      } else {
        const { error } = await userClient.rpc("place_service_order", {
          p_service_id: req.params.id,
          p_customer_name: customerName || null,
          p_customer_mobile: customerMobile || null,
          p_customer_details: customerDetails,
          p_documents: documents
        });
        orderError = error;
      }

      if (orderError) {
        console.error("SERVICE ORDER ERROR:", orderError.message);
        if (uploadedPaths.length) {
          await supabaseAdmin.storage.from("service-documents").remove(uploadedPaths);
        }
        return res.redirect("/retailer/dashboard?order=error");
      }

      return res.redirect("/retailer/dashboard?order=success");
    } catch (err) {
      console.error("SERVICE ORDER ERROR:", err);
      if (uploadedPaths.length) {
        await supabaseAdmin.storage.from("service-documents").remove(uploadedPaths);
      }
      return res.redirect("/retailer/dashboard?order=error");
    }
  }
);

function isValidManualPanImage(file) {
  if (!file || !Buffer.isBuffer(file.buffer)) return false;

  const b = file.buffer;

  if (file.mimetype === "image/jpeg") {
    return b.length >= 3 &&
      b[0] === 0xFF && b[1] === 0xD8 && b[2] === 0xFF;
  }

  if (file.mimetype === "image/png") {
    return b.length >= 8 &&
      b.subarray(0, 8).equals(
        Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])
      );
  }

  return false;
}

function createManualPanPdf(data) {
  return new Promise((resolve, reject) => {
    try {
      const path = require("path");
      const hindiFont = fontkit.openSync(
        path.join(__dirname, "assets/fonts/NotoSansDevanagari-VF.ttf")
      );

      const doc = new PDFDocument({
        size: "A4",
        margin: 40,
        info: {
          Title: "Non-Official PAN Information Sheet",
          Author: "Sahil Computer"
        }
      });

      const chunks = [];
      doc.on("data", chunk => chunks.push(chunk));
      doc.on("error", reject);
      doc.on("end", () => resolve(Buffer.concat(chunks)));

      doc.registerFont(
        "Roboto",
        path.join(__dirname, "assets/fonts/Roboto-Regular.ttf")
      );

      function drawMixed(value, x, y, size, color = "#243247") {
        const parts = String(value).split(/([\u0900-\u097F]+)/u).filter(Boolean);
        let cursor = x;

        for (const part of parts) {
          if (/[\u0900-\u097F]/u.test(part)) {
            const shaped = hindiFont.layout(part);
            const scale = size / hindiFont.unitsPerEm;

            for (let i = 0; i < shaped.glyphs.length; i++) {
              const glyph = shaped.glyphs[i];
              const pos = shaped.positions[i];

              if (glyph.path && glyph.path.toSVG()) {
                doc.save();
                doc.translate(
                  cursor + pos.xOffset * scale,
                  y - pos.yOffset * scale
                );
                doc.scale(scale, -scale);
                doc.path(glyph.path.toSVG()).fill(color);
                doc.restore();
              }

              cursor += pos.xAdvance * scale;
            }
          } else {
            doc.font("Roboto").fontSize(size).fillColor(color);
            doc.text(part, cursor, y - size, { lineBreak: false });
            cursor += doc.widthOfString(part);
          }
        }

        return cursor - x;
      }

      function box(x, y, w, h, fill, stroke = fill) {
        doc.roundedRect(x, y, w, h, 9)
          .fillAndStroke(fill, stroke);
      }

      function labelValue(label, value, x, y, maxWidth = 470) {
        const labelWidth = drawMixed(label, x, y, 10, "#526176");
        drawMixed(String(value || "—"), x + labelWidth + 5, y, 10, "#17283F");
      }

      const left = 40;
      const width = 515;

      // Background
      doc.rect(0, 0, 595.28, 841.89).fill("#F3F6FB");

      // Colorful, clearly non-official header
      box(left, 35, width, 105, "#15345B", "#15345B");
      doc.rect(left, 35, 7, 105).fill("#19A7A1");

      drawMixed(
        "NON-OFFICIAL PAN INFORMATION SHEET",
        62, 70, 16, "#FFFFFF"
      );
      drawMixed(
        "SAHIL COMPUTER",
        62, 94, 10, "#8FE3DE"
      );
      drawMixed(
        "निजी जानकारी की प्रिंट शीट",
        62, 119, 12, "#FFFFFF"
      );

      box(400, 48, 137, 25, "#FCE8B2", "#FCE8B2");
      drawMixed("NOT OFFICIAL", 415, 65, 10, "#805000");

      // Disclaimer
      box(left, 153, width, 57, "#FFF5DD", "#EACB86");
      drawMixed(
        "महत्वपूर्ण सूचना",
        55, 176, 11, "#805000"
      );
      drawMixed(
        "यह सरकारी PAN Card या PAN आवंटन प्रमाण नहीं है।",
        55, 197, 10, "#805000"
      );

      // Customer information
      box(left, 224, width, 205, "#FFFFFF", "#DCE4EF");
      doc.roundedRect(left, 224, width, 34, 8).fill("#E5EFFB");
      drawMixed("ग्राहक की जानकारी", 55, 247, 13, "#15345B");

      labelValue("प्रक्रिया संदर्भ:", data.processLabel, 57, 284);
      labelValue("पूरा नाम:", data.customerName, 57, 318);
      labelValue("पिता का नाम:", data.fatherName, 57, 352);
      labelValue("जन्मतिथि:", data.dob, 57, 386);
      labelValue("Gender:", data.gender, 310, 386);

      if (data.panNumber) {
        labelValue("PAN नंबर:", data.panNumber, 57, 414);
      }

      // Photo and signature
      drawMixed(
        "ग्राहक की फोटो और हस्ताक्षर",
        45, 459, 13, "#15345B"
      );

      box(45, 475, 190, 153, "#FFFFFF", "#B9CBDD");
      box(260, 475, 275, 153, "#FFFFFF", "#B9CBDD");

      drawMixed("फोटो", 60, 499, 11, "#526176");
      drawMixed("हस्ताक्षर", 275, 499, 11, "#526176");

      doc.image(data.photo, 60, 507, {
        fit: [160, 108],
        align: "center",
        valign: "center"
      });

      doc.image(data.signature, 275, 507, {
        fit: [245, 108],
        align: "center",
        valign: "center"
      });

      // Payment and generation details
      box(left, 650, width, 95, "#E8F6F4", "#B5DDD7");
      drawMixed("PDF तैयार होने का विवरण", 55, 674, 12, "#12665E");

      drawMixed(
        "तैयार होने की तारीख और समय (भारतीय समय):",
        55, 699, 9, "#405A65"
      );
      drawMixed(data.generatedAt, 55, 716, 9, "#17283F");

      drawMixed("भुगतान संदर्भ:", 55, 735, 8, "#405A65");
      drawMixed(data.reference, 145, 735, 7, "#17283F");

      // Self-generated private reference QR (not a government QR)
      if (data.qrBuffer) {
        doc.image(data.qrBuffer, 465, 660, { fit: [65, 65] });
        drawMixed("PRIVATE REFERENCE - NOT OFFICIAL", 405, 739, 6, "#805000");
      }

      // Footer
      drawMixed(
        "SAHIL COMPUTER  |  निजी उपयोग हेतु",
        110, 777, 10, "#15345B"
      );
      drawMixed(
        "इस शीट को आधिकारिक सरकारी पहचान पत्र के रूप में इस्तेमाल न करें।",
        55, 803, 9, "#9B3C36"
      );

      doc.end();
    } catch (err) {
      reject(err);
    }
  });
}
app.post(
  "/retailer/manual-pan-pdf",
  requireApprovedRetailer,
  (req, res, next) => {
    manualPanUpload.fields([
      { name: "photo", maxCount: 1 },
      { name: "signature", maxCount: 1 }
    ])(req, res, (err) => {
      if (err) {
        console.error("MANUAL PAN UPLOAD ERROR:", err.message);
        return res.redirect("/retailer/dashboard?manual-pan=upload-error");
      }
      verifyCsrfToken(req, res, next);
    });
  },
  async (req, res) => {
    const uploadedPaths = [];

    try {
      const customerName = String(req.body.customer_name || "").trim();
      const customerMobile = String(req.body.customer_mobile || "").trim();
      const fatherName = String(req.body.father_name || "").trim();
      const dob = String(req.body.date_of_birth || "").trim();
      const gender = String(req.body.gender || "").trim();
      const panNumber = String(req.body.pan_number || "").trim().toUpperCase();
      const processType = String(req.body.process_type || "");
      const consent = String(req.body.customer_consent || "");

      const photo = req.files?.photo?.[0];
      const signature = req.files?.signature?.[0];


      if (
        !customerName || customerName.length > 100 ||
        !fatherName || fatherName.length > 100 ||
        !["Male", "Female", "Other"].includes(gender) ||
        !["NSDL", "UTI"].includes(processType) ||
        consent !== "yes" ||
        !/^\d{4}-\d{2}-\d{2}$/.test(dob) ||
        !photo || !signature ||
        !isValidManualPanImage(photo) ||
        !isValidManualPanImage(signature) ||
        (panNumber && !/^[A-Z]{5}[0-9]{4}[A-Z]$/.test(panNumber))
      ) {
        return res.status(400).send(
          "जानकारी, सहमति, PAN नंबर या फोटो/हस्ताक्षर सही नहीं हैं।"
        );
      }

      const parsedDob = new Date(dob + "T00:00:00.000Z");
      if (
        Number.isNaN(parsedDob.getTime()) ||
        parsedDob.toISOString().slice(0, 10) !== dob
      ) {
        return res.status(400).send("जन्मतिथि सही नहीं है।");
      }

      const todayIndia = new Intl.DateTimeFormat("en-CA", {
        timeZone: "Asia/Kolkata",
        year: "numeric",
        month: "2-digit",
        day: "2-digit"
      }).format(new Date());

      if (dob > todayIndia) {
        return res.status(400).send("जन्मतिथि भविष्य की नहीं हो सकती।");
      }

      const { data: service, error: serviceError } = await supabaseAdmin
        .from("services")
        .select("id,name,price,is_active")
        .eq("name", "Manual PAN PDF")
        .eq("is_active", true)
        .maybeSingle();

      if (serviceError || !service) {
        console.error("MANUAL PAN SERVICE NOT FOUND");
        return res.status(404).send(
          "Manual PAN Service नहीं मिली या Active नहीं है।"
        );
      }



      const retailerId = req.session.user.id;
      const documents = [];

      const filesToUpload = [
        { file: photo, label: "Customer Photo" },
        { file: signature, label: "Customer Signature" }
      ];

      for (const item of filesToUpload) {
        const extension = {
          "image/jpeg": ".jpg",
          "image/png": ".png"
        }[item.file.mimetype];

        if (!extension) {
          throw new Error("Unsupported Manual PAN image");
        }

        const path = `${retailerId}/${crypto.randomUUID()}${extension}`;

        const { error: storageError } = await supabaseAdmin.storage
          .from("service-documents")
          .upload(path, item.file.buffer, {
            contentType: item.file.mimetype,
            upsert: false
          });

        if (storageError) throw storageError;

        uploadedPaths.push(path);
        documents.push({
          path,
          name: item.label,
          type: item.file.mimetype
        });
      }

      const customerDetails =
        "Process Type: " + (processType === "NSDL" ? "NSDL / Protean" : "UTIITSL") +
        "\nFather Name: " + fatherName +
        "\nDate of Birth: " + dob +
        "\nGender: " + gender +
        "\nPAN Number: " + (panNumber || "Not provided") +
        "\nCustomer consent: Yes";

      const userClient = getUserClient(req);

      const { error: orderError } = await userClient.rpc("place_service_order", {
        p_service_id: service.id,
        p_customer_name: customerName,
        p_customer_mobile: customerMobile,
        p_customer_details: customerDetails,
        p_documents: documents
      });

      if (orderError) throw orderError;

      return res.redirect("/retailer/dashboard?order=success");

    } catch (err) {
      console.error("MANUAL PAN ORDER ERROR:", err.message);

      if (uploadedPaths.length) {
        await supabaseAdmin.storage
          .from("service-documents")
          .remove(uploadedPaths);
      }

      return res.status(400).send(
        "Manual PAN अनुरोध जमा नहीं हो पाया। Wallet और Service की जानकारी जाँचें।"
      );
    }
  }
);

// Retailer Dashboard
app.get("/retailer/dashboard", requireApprovedRetailer, async (req, res) => {
  if (!req.session.user || req.session.user.role !== "retailer") {
    return res.redirect("/retailer/login");
  }

  try {
    const userClient = getUserClient(req);

    const { data: retailer, error } = await userClient
      .from("profiles")
      .select("full_name,mobile,shop_name,address,status,retailer_id,wallet_balance,email")
      .eq("id", req.session.user.id)
      .single();

    if (error || !retailer) {
      return res.status(500).send("आपकी जानकारी लोड नहीं हो पाई।");
    }

    const { data: transactions, error: txError } = await userClient
      .from("wallet_transactions")
      .select("id,amount,type,payment_method,reference,status,admin_note,created_at,processed_at")
      .eq("retailer_id", req.session.user.id)
      .order("created_at", { ascending: false })
      .limit(20);

    if (txError) {
      console.error("WALLET HISTORY ERROR:", txError);
    }

    const { data: services, error: servicesError } = await userClient
      .from("services")
      .select("id,name,description,price,price_1_year,price_5_year,offer_price,offer_price_1_year,offer_price_5_year,offer_enabled,offer_starts_at,offer_ends_at")
      .eq("is_active", true)
      .order("name");

    if (servicesError) {
      console.error("SERVICES LOAD ERROR:", servicesError);
    }

    const { data: orders, error: ordersError } = await userClient
      .from("service_orders")
      .select("id,service_name,amount,status,admin_note,created_at,service_result_text,result_file_path,result_file_name,result_files")
      .eq("retailer_id", req.session.user.id)
      .order("created_at", { ascending: false });

    if (ordersError) {
      console.error("SERVICE ORDERS LOAD ERROR:", ordersError);
    }

    const offerNow = Date.now();
    const servicesForView = (services || [])
      .filter(service => String(service.name || "").replace(/\s+/g, " ").trim().toLowerCase() !== "manual pan pdf")
      .map(service => {
      const starts = !service.offer_starts_at ||
        new Date(service.offer_starts_at).getTime() <= offerNow;
      const ends = !service.offer_ends_at ||
        new Date(service.offer_ends_at).getTime() >= offerNow;
      const offerActive = service.offer_enabled === true && starts && ends;

      const basePrice = Number(service.price);
      const offerPrice = Number(service.offer_price);

      const base1 = Number(service.price_1_year);
      const offer1 = Number(service.offer_price_1_year);
      const base5 = Number(service.price_5_year);
      const offer5 = Number(service.offer_price_5_year);

      return {
        ...service,
        offer_is_active: offerActive,
        effective_price: offerActive && Number.isFinite(offerPrice) &&
          offerPrice > 0 && offerPrice < basePrice ? offerPrice : basePrice,
        effective_price_1_year: offerActive && Number.isFinite(offer1) &&
          offer1 > 0 && offer1 < base1 ? offer1 : base1,
        effective_price_5_year: offerActive && Number.isFinite(offer5) &&
          offer5 > 0 && offer5 < base5 ? offer5 : base5
      };
    });

    retailer.email = retailer.email || req.session.user.email || null;
    res.render("retailer-dashboard", {
      retailer,
      transactions: transactions || [],
      services: servicesForView,
      orders: orders || [],
      walletMessage: req.query.wallet || "",
      orderMessage: req.query.order || ""
    });
  } catch (err) {
    res.status(500).send("Dashboard खोलने में समस्या हुई।");
  }
});

// Retailer Service Orders Page with Tracking History
app.get("/retailer/service-orders", requireApprovedRetailer, async (req, res) => {
  if (!req.session.user || req.session.user.role !== "retailer") {
    return res.redirect("/retailer/login");
  }

  try {
    const userClient = getUserClient(req);
    const { data: orders, error } = await userClient
      .from("service_orders")
      .select("id,tracking_id,updated_at,service_name,amount,status,admin_note,created_at,service_result_text,result_file_path,result_file_name,result_files")
      .eq("retailer_id", req.session.user.id)
      .order("created_at", { ascending: false });

    if (error) throw error;

    const orderIds = (orders || []).map(order => order.id);
    let history = [];

    if (orderIds.length) {
      const { data: historyRows, error: historyError } = await userClient
        .from("service_order_history")
        .select("order_id,old_status,new_status,admin_note,created_at")
        .in("order_id", orderIds)
        .order("created_at", { ascending: true });

      if (historyError) throw historyError;
      history = historyRows || [];
    }

    const ordersWithHistory = (orders || []).map(order => ({
      ...order,
      history: history.filter(item => item.order_id === order.id)
    }));

    res.render("retailer-service-orders", { orders: ordersWithHistory, cancelMessage: req.query.cancel || "" });
  } catch (err) {
    console.error("RETAILER ORDERS PAGE ERROR:", err);
    res.status(500).send("Service Orders खोलने में समस्या हुई।");
  }
});

// Refresh only the retailer's order list with tracking history
app.get("/retailer/service-orders/refresh", requireApprovedRetailer, async (req, res) => {
  if (!req.session.user || req.session.user.role !== "retailer") {
    return res.status(401).send("कृपया दोबारा Login करें।");
  }

  try {
    const userClient = getUserClient(req);
    const { data: orders, error } = await userClient
      .from("service_orders")
      .select("id,tracking_id,updated_at,service_name,amount,status,admin_note,created_at,service_result_text,result_file_path,result_file_name,result_files")
      .eq("retailer_id", req.session.user.id)
      .order("created_at", { ascending: false });

    if (error) throw error;

    const orderIds = (orders || []).map(order => order.id);
    let history = [];

    if (orderIds.length) {
      const { data: historyRows, error: historyError } = await userClient
        .from("service_order_history")
        .select("order_id,old_status,new_status,admin_note,created_at")
        .in("order_id", orderIds)
        .order("created_at", { ascending: true });

      if (historyError) throw historyError;
      history = historyRows || [];
    }

    const ordersWithHistory = (orders || []).map(order => ({
      ...order,
      history: history.filter(item => item.order_id === order.id)
    }));

    res.render("partials/retailer-service-orders-list", { orders: ordersWithHistory });
  } catch (err) {
    console.error("RETAILER ORDERS REFRESH ERROR:", err);
    res.status(500).send("Orders refresh में समस्या हुई।");
  }
});

// Retailer Cancel Pending Service Order
app.post("/retailer/service-orders/:id/cancel", requireApprovedRetailer, async (req, res) => {
  if (!req.session.user || req.session.user.role !== "retailer") {
    return res.redirect("/retailer/login");
  }

  try {
    const userClient = getUserClient(req);

    const { data, error } = await userClient.rpc(
      "retailer_cancel_service_order",
      { p_order_id: req.params.id }
    );

    if (error) throw error;

    if (data !== true) {
      throw new Error("Cancellation was not confirmed");
    }

    return res.redirect("/retailer/service-orders?cancel=success");
  } catch (err) {
    console.error("RETAILER CANCEL ORDER ERROR:", err);
    return res.redirect("/retailer/service-orders?cancel=error");
  }
});

app.post("/retailer/logout", (req, res) => {
  req.session.destroy(() => {
    res.redirect("/retailer/login");
  });
});

// Admin Login
app.get("/admin/login", (req, res) => {
  if (req.session.user && req.session.user.role === "admin") {
    return res.redirect("/admin");
  }
  res.render("admin-login", { error: null });
});

app.post("/admin/login", async (req, res) => {
  const { email, password } = req.body;

  try {
    const { data, error } = await supabase.auth.signInWithPassword({
      email,
      password
    });

    if (error || !data.session) {
      return res.status(401).render("admin-login", {
        error: "Email या Password गलत है।"
      });
    }

    const userClient = createClient(
      process.env.SUPABASE_URL,
      process.env.SUPABASE_ANON_KEY,
      {
        global: {
          headers: {
            Authorization: `Bearer ${data.session.access_token}`
          }
        }
      }
    );

    const { data: profile, error: profileError } = await userClient
      .from("profiles")
      .select("role,status")
      .eq("id", data.user.id)
      .single();

    if (profileError || !profile || profile.role !== "admin" || profile.status !== "approved") {
      return res.status(403).render("admin-login", {
        error: "इस अकाउंट को Admin की अनुमति नहीं है।"
      });
    }

    req.session.regenerate((regenError) => {
      if (regenError) {
        console.error("ADMIN SESSION REGENERATE ERROR:", regenError);
        return res.status(500).send("नई Admin Login session नहीं बन पाई।");
      }

      req.session.user = {
        id: data.user.id,
        email: data.user.email,
        accessToken: data.session.access_token,
        refreshToken: data.session.refresh_token,
        expiresAt: data.session.expires_at,
        role: "admin"
      };

      req.session.save((saveError) => {
        if (saveError) {
          console.error("ADMIN SESSION SAVE ERROR:", saveError);
          return res.status(500).send("Admin login session save नहीं हो पाया।");
        }
        res.redirect("/admin");
      });
    });
  } catch (err) {
    res.status(500).render("admin-login", {
      error: "अभी Login नहीं हो पाया। दोबारा कोशिश करें।"
    });
  }
});

// Admin-only Aadhaar PAN Reveal
app.post("/admin/aadhaar-pan/:orderId/reveal", async (req, res) => {
  res.set({
    "Cache-Control": "no-store, no-cache, must-revalidate, private",
    "Pragma": "no-cache",
    "Expires": "0"
  });

  if (!req.session.user || req.session.user.role !== "admin") {
    return res.status(403).json({ error: "Admin login required" });
  }

  if (!/^[0-9a-f-]{36}$/i.test(req.params.orderId)) {
    return res.status(400).json({ error: "Invalid order ID" });
  }

  try {
    const { data: profile, error: profileError } = await supabaseAdmin
      .from("profiles")
      .select("role,status")
      .eq("id", req.session.user.id)
      .single();

    if (
      profileError ||
      !profile ||
      profile.role !== "admin" ||
      profile.status !== "approved"
    ) {
      return res.status(403).json({ error: "Approved Admin required" });
    }

    const { data: order, error: orderError } = await supabaseAdmin
      .from("service_orders")
      .select("id,service_name,status")
      .eq("id", req.params.orderId)
      .maybeSingle();

    if (
      orderError ||
      !order ||
      order.service_name !== "Aadhaar to PAN Find" ||
      order.status === "rejected"
    ) {
      return res.status(404).json({ error: "Aadhaar request unavailable" });
    }

    const { data: aadhaar, error: revealError } = await supabaseAdmin
      .rpc("admin_reveal_aadhaar_pan", {
        p_order_id: req.params.orderId
      });

    if (revealError || typeof aadhaar !== "string" || !/^[0-9]{12}$/.test(aadhaar)) {
      console.error("AADHAAR PAN REVEAL ERROR:", revealError?.message || "Invalid result");
      return res.status(500).json({ error: "Aadhaar reveal नहीं हो पाया" });
    }

    return res.json({ aadhaar });
  } catch (err) {
    console.error("AADHAAR PAN ADMIN ERROR:", err.message);
    return res.status(500).json({ error: "Request पूरी नहीं हो पाई" });
  }
});

// Admin-only Minor / Major PAN Application Aadhaar Reveal
app.post("/admin/pan-application/:orderId/reveal", async (req, res) => {
  res.set({
    "Cache-Control": "no-store, no-cache, must-revalidate, private",
    "Pragma": "no-cache",
    "Expires": "0"
  });

  if (!req.session.user || req.session.user.role !== "admin") {
    return res.status(403).json({ error: "Admin login required" });
  }

  if (!/^[0-9a-f-]{36}$/i.test(req.params.orderId)) {
    return res.status(400).json({ error: "Invalid order ID" });
  }

  try {
    const { data: profile, error: profileError } = await supabaseAdmin
      .from("profiles")
      .select("role,status")
      .eq("id", req.session.user.id)
      .single();

    if (
      profileError ||
      !profile ||
      profile.role !== "admin" ||
      profile.status !== "approved"
    ) {
      return res.status(403).json({ error: "Approved Admin required" });
    }

    const { data: order, error: orderError } = await supabaseAdmin
      .from("service_orders")
      .select("id,service_name,status")
      .eq("id", req.params.orderId)
      .maybeSingle();

    if (
      orderError ||
      !order ||
      !["Minor PAN Application", "Major PAN Application"].includes(order.service_name) ||
      order.status === "rejected"
    ) {
      return res.status(404).json({ error: "PAN application unavailable" });
    }

    const userClient = getUserClient(req);
    const { data: aadhaar, error: revealError } = await userClient
      .rpc("admin_reveal_pan_application_aadhaar", {
        p_order_id: req.params.orderId
      });

    if (revealError || typeof aadhaar !== "string" || !/^[0-9]{12}$/.test(aadhaar)) {
      console.error("PAN APPLICATION REVEAL ERROR:", revealError?.message || "Invalid result");
      return res.status(500).json({ error: "Aadhaar reveal नहीं हो पाया" });
    }

    return res.json({ aadhaar });
  } catch (err) {
    console.error("PAN APPLICATION ADMIN ERROR:", err.message);
    return res.status(500).json({ error: "Request पूरी नहीं हो पाई" });
  }
});

// Secure Service Order Document Access
app.get("/service-orders/:orderId/documents/:index", async (req, res) => {
  if (
    !req.session?.user ||
    !["admin", "retailer"].includes(req.session.user.role)
  ) {
    return res.status(401).send("कृपया दोबारा Login करें।");
  }

  try {
    const { data: profile, error: profileError } = await supabaseAdmin
      .from("profiles")
      .select("role,status")
      .eq("id", req.session.user.id)
      .maybeSingle();

    if (profileError) {
      console.error("DOCUMENT ACCESS AUTH ERROR:", profileError.message);
      return res.status(503).send("Account सुरक्षा जाँच उपलब्ध नहीं है।");
    }

    if (
      !profile ||
      profile.role !== req.session.user.role ||
      profile.status !== "approved"
    ) {
      return res.status(403).send("Approved Account आवश्यक है।");
    }

    const { data: order, error } = await supabaseAdmin
      .from("service_orders")
      .select("retailer_id,document_paths")
      .eq("id", req.params.orderId)
      .maybeSingle();

    if (error || !order) {
      return res.status(404).send("Order नहीं मिला।");
    }

    if (
      req.session.user.role === "retailer" &&
      order.retailer_id !== req.session.user.id
    ) {
      return res.status(403).send("आपको इस दस्तावेज़ की अनुमति नहीं है।");
    }

    const index = Number(req.params.index);
    const documents = Array.isArray(order.document_paths)
      ? order.document_paths
      : [];

    if (!Number.isInteger(index) || index < 0 || index >= documents.length) {
      return res.status(404).send("दस्तावेज़ नहीं मिला।");
    }

    const document = documents[index];

    if (!document || typeof document.path !== "string" || !document.path.trim()) {
      return res.status(404).send("दस्तावेज़ का रिकॉर्ड गलत है।");
    }

    const { data, error: signedError } = await supabaseAdmin.storage
      .from("service-documents")
      .createSignedUrl(document.path, 60);

    if (signedError || !data?.signedUrl) {
      throw signedError || new Error("Signed URL नहीं बन पाया।");
    }

    res.set({
      "Cache-Control": "no-store, no-cache, must-revalidate, private",
      "Pragma": "no-cache",
      "Expires": "0"
    });

    return res.redirect(data.signedUrl);
  } catch (err) {
    console.error("DOCUMENT ACCESS ERROR:", err);
    return res.status(500).send("दस्तावेज़ अभी नहीं खुल पाया।");
  }
});


// Admin: Save Multiple Service Order Results
app.post(
  "/admin/service-orders/:id/result",
  requireApprovedAdmin,
  (req, res, next) => {
    upload.array("result_files", 6)(req, res, (err) => {
      if (err) {
        console.error("ADMIN RESULT UPLOAD ERROR:", err.message);
        return res.redirect("/admin/service-orders?upload=error");
      }
      verifyCsrfToken(req, res, next);
    });
  },
  async (req, res) => {
  const uploadedPaths = [];

  try {
    const { data: order, error } = await supabaseAdmin
      .from("service_orders")
      .select("id,retailer_id,result_files,result_file_path,result_file_name")
      .eq("id", req.params.id)
      .single();

    if (error || !order) throw error || new Error("Order नहीं मिला।");

    const resultText = String(req.body.result_text || "").trim();
    const files = Array.isArray(order.result_files) ? [...order.result_files] : [];

    if (order.result_file_path && !files.some(f => f.path === order.result_file_path)) {
      files.push({
        path: order.result_file_path,
        name: order.result_file_name || "पुरानी Result File"
      });
    }

    for (const file of (req.files || [])) {
      const extension = {
        "image/jpeg": ".jpg",
        "image/png": ".png",
        "image/webp": ".webp",
        "application/pdf": ".pdf"
      }[file.mimetype];

      if (!extension) throw new Error("गलत फाइल प्रकार।");

      const path = `${order.retailer_id}/results/${crypto.randomUUID()}${extension}`;

      const { error: storageError } = await supabaseAdmin.storage
        .from("service-documents")
        .upload(path, file.buffer, { contentType: file.mimetype, upsert: false });

      if (storageError) throw storageError;

      uploadedPaths.push(path);
      files.push({ path, name: file.originalname, downloaded_at: null });
    }

    if (files.length > 6) throw new Error("एक Order में अधिकतम 6 Result Files रख सकते हैं।");

    const resultUpdate = {
      service_result_text: resultText,
      result_files: files
    };

    if ((req.files || []).length > 0) {
      resultUpdate.first_downloaded_at = null;
    }

    const { error: updateError } = await supabaseAdmin
      .from("service_orders")
      .update(resultUpdate)
      .eq("id", req.params.id);

    if (updateError) throw updateError;

    return res.redirect("/admin/service-orders?order=result-saved");
  } catch (err) {
    if (uploadedPaths.length) {
      await supabaseAdmin.storage.from("service-documents").remove(uploadedPaths);
    }
    console.error("SERVICE RESULT SAVE ERROR:", err);
    return res.status(400).send("Result सेव नहीं हुआ: " + err.message);
  }
});

// Secure Multiple Result File Access
app.get("/service-orders/:orderId/result/:fileIndex", async (req, res) => {
  if (!req.session.user || !["admin", "retailer"].includes(req.session.user.role)) {
    return res.redirect("/retailer/login");
  }

  try {
    const { data: order, error } = await supabaseAdmin
      .from("service_orders")
      .select("retailer_id,result_files,result_file_path,result_file_name")
      .eq("id", req.params.orderId)
      .single();

    if (error || !order) return res.status(404).send("Order नहीं मिला।");

    if (req.session.user.role === "retailer" && order.retailer_id !== req.session.user.id) {
      return res.status(403).send("आपको इस Result की अनुमति नहीं है।");
    }

    let files = Array.isArray(order.result_files) ? [...order.result_files] : [];
    if (
      order.result_file_path &&
      !files.some(file => file && file.path === order.result_file_path)
    ) {
      files.push({
        path: order.result_file_path,
        name: order.result_file_name || "Result File"
      });
    }

    const index = Number(req.params.fileIndex);
    if (!Number.isInteger(index) || index < 0 || index >= files.length) {
      return res.status(404).send("Result फाइल उपलब्ध नहीं है।");
    }

    const { data, error: signedError } = await supabaseAdmin.storage
      .from("service-documents")
      .createSignedUrl(files[index].path, 60);

    if (signedError || !data) { console.error("RESULT FILE UNAVAILABLE:", signedError); return res.status(404).send("यह Result फाइल अब उपलब्ध नहीं है। कृपया Admin से संपर्क करें।"); }

    if (req.session.user.role === "retailer") {
      const selectedFile = files[index];

      if (!selectedFile.downloaded_at) {
        const updatedFiles = [...files];
        updatedFiles[index] = {
          ...selectedFile,
          downloaded_at: new Date().toISOString()
        };

        const { error: timeError } = await supabaseAdmin
          .from("service_orders")
          .update({ result_files: updatedFiles })
          .eq("id", req.params.orderId);

        if (timeError) throw timeError;
      }
    }

    return res.redirect(data.signedUrl);
  } catch (err) {
    console.error("SERVICE RESULT ACCESS ERROR:", err);
    return res.status(500).send("Result फाइल अभी नहीं खुल पाई।");
  }
});

// Legacy single Result File Access
app.get("/service-orders/:orderId/result", async (req, res) => {
  if (!req.session.user || !["admin", "retailer"].includes(req.session.user.role)) {
    return res.redirect("/retailer/login");
  }

  try {
    const { data: order, error } = await supabaseAdmin
      .from("service_orders")
      .select("retailer_id,result_file_path,result_file_name,result_files,first_downloaded_at")
      .eq("id", req.params.orderId)
      .single();

    if (error || !order || !order.result_file_path) {
      return res.status(404).send("Result फाइल उपलब्ध नहीं है।");
    }

    if (req.session.user.role === "retailer" && order.retailer_id !== req.session.user.id) {
      return res.status(403).send("आपको इस Result की अनुमति नहीं है।");
    }

    const { data, error: signedError } = await supabaseAdmin.storage
      .from("service-documents")
      .createSignedUrl(order.result_file_path, 60);

    if (signedError || !data) { console.error("RESULT FILE UNAVAILABLE:", signedError); return res.status(404).send("यह Result फाइल अब उपलब्ध नहीं है। कृपया Admin से संपर्क करें।"); }

    if (req.session.user.role === "retailer") {
      const downloadedAt = new Date().toISOString();
      const updatedFiles = Array.isArray(order.result_files)
        ? [...order.result_files]
        : [];

      let fileIndex = updatedFiles.findIndex(
        file => file && file.path === order.result_file_path
      );

      if (fileIndex === -1) {
        updatedFiles.push({
          path: order.result_file_path,
          name: order.result_file_name || "Result File",
          downloaded_at: downloadedAt
        });
      } else if (!updatedFiles[fileIndex].downloaded_at) {
        updatedFiles[fileIndex] = {
          ...updatedFiles[fileIndex],
          downloaded_at: downloadedAt
        };
      }

      const firstDownloadedAt =
        order.first_downloaded_at ||
        (fileIndex !== -1 && updatedFiles[fileIndex].downloaded_at) ||
        downloadedAt;

      const { error: timeError } = await supabaseAdmin
        .from("service_orders")
        .update({
          result_files: updatedFiles,
          first_downloaded_at: firstDownloadedAt
        })
        .eq("id", req.params.orderId);

      if (timeError) throw timeError;
    }

    return res.redirect(data.signedUrl);
  } catch (err) {
    console.error("SERVICE RESULT ACCESS ERROR:", err);
    return res.status(500).send("Result फाइल अभी नहीं खुल पाई।");
  }
});

// Admin Dashboard
app.get("/admin", requireApprovedAdmin, async (req, res) => {
  try {
    const userClient = getUserClient(req);

    const { data: retailers, error } = await userClient
      .from("profiles")
      .select("id,full_name,mobile,shop_name,address,role,status,created_at,wallet_balance")
      .eq("role", "retailer")
      .order("created_at", { ascending: false });

    if (error) throw error;

    const { data: walletRequests, error: walletError } = await supabaseAdmin
      .from("wallet_transactions")
      .select("id,retailer_id,amount,payment_method,reference,payment_proof_path,status,created_at")
      .eq("type", "add_money")
      .order("created_at", { ascending: false });

    if (walletError) throw walletError;

    const { data: servicePurchaseTransactions, error: purchaseError } = await supabaseAdmin
      .from("wallet_transactions")
      .select("amount")
      .eq("type", "service_purchase")
      .eq("status", "approved");

    if (purchaseError) throw purchaseError;

    const retailerIds = [...new Set((walletRequests || []).map(tx => tx.retailer_id))];
    let walletProfiles = [];

    if (retailerIds.length > 0) {
      const { data, error: profileError } = await supabaseAdmin
        .from("profiles")
        .select("id,full_name,mobile,shop_name,retailer_id")
        .in("id", retailerIds);

      if (profileError) throw profileError;
      walletProfiles = data || [];
    }

    const profileMap = Object.fromEntries(
      walletProfiles.map(profile => [profile.id, profile])
    );

    const requestsWithRetailers = (walletRequests || []).map(tx => ({
      ...tx,
      retailer: profileMap[tx.retailer_id] || null
    }));

    const { data: services, error: servicesError } = await supabaseAdmin
      .from("services")
      .select("id,name,description,price,price_1_year,price_5_year,offer_price,offer_price_1_year,offer_price_5_year,offer_enabled,offer_starts_at,offer_ends_at,is_active,created_at")
      .order("created_at", { ascending: false });

    if (servicesError) throw servicesError;

    const { data: serviceOrders, error: ordersError } = await supabaseAdmin
      .from("service_orders")
      .select("id,tracking_id,updated_at,retailer_id,service_id,service_name,amount,status,admin_note,created_at,customer_name,customer_mobile,customer_details,document_paths,service_result_text,result_file_path,result_file_name,result_files,first_downloaded_at")
      .order("created_at", { ascending: false });

    if (ordersError) throw ordersError;

    const { data: refundTransactions, error: refundError } = await supabaseAdmin
      .from("wallet_transactions")
      .select("amount")
      .eq("type", "service_refund")
      .eq("status", "approved");

    if (refundError) throw refundError;

    const orderRetailerIds = [...new Set((serviceOrders || []).map(order => order.retailer_id))];
    let orderProfiles = [];

    if (orderRetailerIds.length > 0) {
      const { data, error: orderProfilesError } = await supabaseAdmin
        .from("profiles")
        .select("id,full_name,mobile,shop_name,retailer_id")
        .in("id", orderRetailerIds);

      if (orderProfilesError) throw orderProfilesError;
      orderProfiles = data || [];
    }

    const orderProfileMap = Object.fromEntries(
      orderProfiles.map(profile => [profile.id, profile])
    );

    const ordersWithRetailers = (serviceOrders || []).map(order => ({
      ...order,
      retailer: orderProfileMap[order.retailer_id] || null
    }));

    const isAadhaarOrder = order =>
      order.service_name === "Aadhaar Assistance - Madhya Pradesh" ||
      order.service_name === "Aadhaar Assistance - Other States";

    const aadhaarRequests = ordersWithRetailers.filter(isAadhaarOrder);
    const otherServiceOrders = ordersWithRetailers.filter(order => !isAadhaarOrder(order));

    res.render("admin-dashboard", {
      email: req.session.user.email,
      retailers: retailers || [],
      walletRequests: requestsWithRetailers,
      servicePurchaseTransactions: servicePurchaseTransactions || [],
      services: services || [],
      serviceOrders: otherServiceOrders,
      aadhaarRequests,
      refundTransactions: refundTransactions || [],
      message: req.query.updated || null
    });
  } catch (err) {
    console.error("ADMIN DASHBOARD ERROR:", err);
    res.status(500).send("Admin Dashboard जानकारी लोड नहीं हो पाई।");
  }
});

// Separate Admin Retailer Service Orders Page
app.get("/admin/service-orders", requireApprovedAdmin, async (req, res) => {
  try {
    const { data: serviceOrders, error } = await supabaseAdmin
      .from("service_orders")
      .select("id,tracking_id,updated_at,retailer_id,service_id,service_name,amount,status,admin_note,created_at,customer_name,customer_mobile,customer_details,document_paths,service_result_text,result_file_path,result_file_name,result_files,first_downloaded_at")
      .order("created_at", { ascending: false });

    if (error) throw error;

    const orderRetailerIds = [...new Set((serviceOrders || []).map(order => order.retailer_id))];
    let orderProfiles = [];

    if (orderRetailerIds.length > 0) {
      const { data, error: profileError } = await supabaseAdmin
        .from("profiles")
        .select("id,full_name,mobile,shop_name,retailer_id")
        .in("id", orderRetailerIds);

      if (profileError) throw profileError;
      orderProfiles = data || [];
    }

    const profileMap = Object.fromEntries(orderProfiles.map(profile => [profile.id, profile]));
    const isAadhaarOrder = order =>
      order.service_name === "Aadhaar Assistance - Madhya Pradesh" ||
      order.service_name === "Aadhaar Assistance - Other States";

    const ordersWithRetailers = (serviceOrders || [])
      .filter(order => !isAadhaarOrder(order))
      .map(order => ({
        ...order,
        retailer: profileMap[order.retailer_id] || null
      }));

    res.render("admin-service-orders", {
      serviceOrders: ordersWithRetailers
    });
  } catch (err) {
    console.error("ADMIN SERVICE ORDERS ERROR:", err);
    res.status(500).send("Service Orders जानकारी लोड नहीं हो पाई।");
  }
});

// Separate Retailer Management Page
app.get("/admin/retailers", requireApprovedAdmin, async (req, res) => {
  try {
    const userClient = getUserClient(req);

    const { data: retailers, error } = await userClient
      .from("profiles")
      .select("id,retailer_id,full_name,mobile,shop_name,address,status,created_at,wallet_balance")
      .eq("role", "retailer")
      .order("created_at", { ascending: false });

    if (error) throw error;

    res.render("admin-retailers", {
      retailers: retailers || [],
      message: req.query.updated || null
    });
  } catch (err) {
    console.error("ADMIN RETAILERS ERROR:", err);
    res.status(500).send("Retailer Management जानकारी लोड नहीं हो पाई।");
  }
});


// Separate Wallet Management Page
app.get("/admin/wallet-requests", requireApprovedAdmin, async (req, res) => {
  try {
    const { data: walletRequests, error: walletError } = await supabaseAdmin
      .from("wallet_transactions")
      .select("id,retailer_id,amount,payment_method,reference,payment_proof_path,status,created_at")
      .eq("type", "add_money")
      .order("created_at", { ascending: true });

    if (walletError) throw walletError;

    const retailerIds = [...new Set((walletRequests || []).map(tx => tx.retailer_id))];
    let walletProfiles = [];

    if (retailerIds.length > 0) {
      const { data, error: profileError } = await supabaseAdmin
        .from("profiles")
        .select("id,full_name,mobile,shop_name,retailer_id")
        .in("id", retailerIds);

      if (profileError) throw profileError;
      walletProfiles = data || [];
    }

    const profileMap = Object.fromEntries(
      walletProfiles.map(profile => [profile.id, profile])
    );

    const requestsWithRetailers = (walletRequests || []).map(tx => ({
      ...tx,
      retailer: profileMap[tx.retailer_id] || null
    }));

    res.render("admin-wallet-requests", {
      walletRequests: requestsWithRetailers,
      message: req.query.wallet || null
    });
  } catch (err) {
    console.error("ADMIN WALLET REQUESTS ERROR:", err);
    res.status(500).send("Wallet Management जानकारी लोड नहीं हो पाई।");
  }
});

// Approve / Reject Retailer
app.post("/admin/retailers/:id/status", requireApprovedAdmin, async (req, res) => {
  const { status } = req.body;

  if (!["approved", "rejected"].includes(status)) {
    return res.status(400).send("गलत Status");
  }

  try {
    const userClient = getUserClient(req);

    const { data: updatedRetailer, error } = await userClient
      .from("profiles")
      .update({ status })
      .eq("id", req.params.id)
      .eq("role", "retailer")
      .select("id")
      .maybeSingle();

    if (error) throw error;

    if (!updatedRetailer) {
      return res.status(404).send("Retailer रिकॉर्ड नहीं मिला।");
    }

    if (req.query.return === "retailers") {
      return res.redirect("/admin/retailers?updated=" + status);
    }

    return res.redirect("/admin?updated=" + status);
  } catch (err) {
    console.error("RETAILER STATUS UPDATE ERROR:", err.message);
    return res.status(500).send("Status अपडेट नहीं हुआ।");
  }
});

// Admin Wallet Request Approval / Rejection
app.post("/admin/wallet/:id/process", requireApprovedAdmin, async (req, res) => {

  const { status } = req.body;

  if (!["approved", "rejected"].includes(status)) {
    return res.status(400).send("गलत Wallet Status");
  }

  try {
    const userClient = getUserClient(req);

    const { data, error } = await userClient.rpc(
      "admin_process_wallet_transaction",
      {
        p_transaction_id: req.params.id,
        p_status: status
      }
    );

    if (error) throw error;

    if (req.query.return === "wallet") {
      return res.redirect("/admin/wallet-requests?wallet=" + status);
    }
    return res.redirect("/admin?wallet=" + status);
  } catch (err) {
    console.error("WALLET PROCESS ERROR:", err);
    return res.status(400).send("Wallet Request अपडेट नहीं हुई।");
  }
});

// Validate and prepare Admin offer settings
function buildOfferSettings(body, isFoodLicense, price, price1, price5) {
  const readPrice = (key) => {
    const raw = String(body[key] ?? "").trim();
    if (!raw) return null;
    const value = Number(raw);
    return Number.isFinite(value) && value > 0 && value <= 1000000
      ? value
      : NaN;
  };

  const offerPrice = readPrice("offer_price");
  const offerPrice1 = readPrice("offer_price_1_year");
  const offerPrice5 = readPrice("offer_price_5_year");

  if ([offerPrice, offerPrice1, offerPrice5].some(Number.isNaN)) {
    return null;
  }

  if (isFoodLicense) {
    if (
      (offerPrice1 !== null && offerPrice1 >= price1) ||
      (offerPrice5 !== null && offerPrice5 >= price5)
    ) return null;

    if (offerPrice !== null) return null;
    if (body.offer_enabled === "true" &&
        offerPrice1 === null && offerPrice5 === null) return null;
  } else {
    if (offerPrice1 !== null || offerPrice5 !== null) return null;
    if (offerPrice !== null && offerPrice >= price) return null;
    if (body.offer_enabled === "true" && offerPrice === null) return null;
  }

  const parseDate = (key) => {
    const raw = String(body[key] ?? "").trim();
    if (!raw) return null;
    if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(raw)) return NaN;
    const value = new Date(raw + "+05:30");
    return Number.isNaN(value.getTime()) ? NaN : value.toISOString();
  };

  const startsAt = parseDate("offer_starts_at");
  const endsAt = parseDate("offer_ends_at");

  if (Number.isNaN(startsAt) || Number.isNaN(endsAt)) return null;
  if (startsAt && endsAt && new Date(startsAt) >= new Date(endsAt)) {
    return null;
  }

  return {
    offer_price: isFoodLicense ? null : offerPrice,
    offer_price_1_year: isFoodLicense ? offerPrice1 : null,
    offer_price_5_year: isFoodLicense ? offerPrice5 : null,
    offer_enabled: body.offer_enabled === "true",
    offer_starts_at: startsAt,
    offer_ends_at: endsAt
  };
}

// Admin: Add New Service
app.post("/admin/services", requireApprovedAdmin, async (req, res) => {

  const name = String(req.body.name || "").trim();
  const description = String(req.body.description || "").trim();
  const isFoodLicense = name.toLowerCase() === "food license";
  const price = Number(req.body.price);
  const price1 = Number(req.body.price_1_year);
  const price5 = Number(req.body.price_5_year);

  if (!name) return res.redirect("/admin?service=invalid");

  if (isFoodLicense) {
    if (
      !Number.isFinite(price1) || price1 <= 0 || price1 > 1000000 ||
      !Number.isFinite(price5) || price5 <= 0 || price5 > 1000000
    ) return res.redirect("/admin?service=invalid");
  } else if (!Number.isFinite(price) || price <= 0 || price > 1000000) {
    return res.redirect("/admin?service=invalid");
  }

  const offerSettings = buildOfferSettings(
    req.body, isFoodLicense, price, price1, price5
  );
  if (!offerSettings) return res.redirect("/admin?service=invalid");

  try {
    const serviceData = {
      name,
      description,
      price: isFoodLicense ? price1 : price,
      price_1_year: isFoodLicense ? price1 : null,
      price_5_year: isFoodLicense ? price5 : null,
      ...offerSettings,
      is_active: true
    };

    const { error } = await supabaseAdmin.from("services").insert(serviceData);
    if (error) throw error;

    return res.redirect("/admin?service=added");
  } catch (err) {
    console.error("ADD SERVICE ERROR:", err);
    return res.status(400).send("Service नहीं जुड़ पाई।");
  }
});

// Admin: Update Service
app.post("/admin/services/:id/update", requireApprovedAdmin, async (req, res) => {

  const name = String(req.body.name || "").trim();
  const description = String(req.body.description || "").trim();
  const isFoodLicense = name.toLowerCase() === "food license";
  const price = Number(req.body.price);
  const price1 = Number(req.body.price_1_year);
  const price5 = Number(req.body.price_5_year);

  if (!name) return res.redirect("/admin?service=invalid");

  if (isFoodLicense) {
    if (
      !Number.isFinite(price1) || price1 <= 0 || price1 > 1000000 ||
      !Number.isFinite(price5) || price5 <= 0 || price5 > 1000000
    ) return res.redirect("/admin?service=invalid");
  } else if (!Number.isFinite(price) || price <= 0 || price > 1000000) {
    return res.redirect("/admin?service=invalid");
  }

  const offerSettings = buildOfferSettings(
    req.body, isFoodLicense, price, price1, price5
  );
  if (!offerSettings) return res.redirect("/admin?service=invalid");

  try {
    const serviceData = {
      name,
      description,
      price: isFoodLicense ? price1 : price,
      price_1_year: isFoodLicense ? price1 : null,
      price_5_year: isFoodLicense ? price5 : null,
      ...offerSettings
    };

    const { error } = await supabaseAdmin.from("services")
      .update(serviceData)
      .eq("id", req.params.id);

    if (error) throw error;
    return res.redirect("/admin?service=updated");
  } catch (err) {
    console.error("UPDATE SERVICE ERROR:", err);
    return res.status(400).send("Service अपडेट नहीं हुई।");
  }
});

// Admin: Activate / Deactivate Service
app.post("/admin/services/:id/toggle", requireApprovedAdmin, async (req, res) => {

  const is_active = req.body.is_active === "true";

  try {
    const { error } = await supabaseAdmin.from("services")
      .update({ is_active })
      .eq("id", req.params.id);

    if (error) throw error;
    return res.redirect("/admin?service=status");
  } catch (err) {
    console.error("SERVICE STATUS ERROR:", err);
    return res.status(400).send("Service Status अपडेट नहीं हुआ।");
  }
});

// Admin: Process, Complete or Reject Service Order
app.post("/admin/service-orders/:id/status", requireApprovedAdmin, async (req, res) => {

  const status = String(req.body.status || "");
  const admin_note = String(req.body.admin_note || "").trim();

  if (!["processing", "completed", "rejected"].includes(status)) {
    return res.status(400).send("गलत Order Status");
  }

  try {
    if (status === "rejected") {
      const userClient = getUserClient(req);

      const { error } = await userClient.rpc(
        "admin_reject_service_order",
        {
          p_order_id: req.params.id,
          p_admin_note: admin_note
        }
      );

      if (error) throw error;
    } else {
      const allowedPrevious = status === "processing"
        ? ["pending"]
        : ["pending", "processing"];

      const { data, error } = await supabaseAdmin
        .from("service_orders")
        .update({ status, admin_note })
        .eq("id", req.params.id)
        .in("status", allowedPrevious)
        .select("id")
        .maybeSingle();

      if (error) throw error;
      if (!data) throw new Error("Order पहले ही Process हो चुका है।");
    }

    return res.redirect("/admin/service-orders?order=updated");
  } catch (err) {
    console.error("UPDATE SERVICE ORDER ERROR:", err);
    return res.status(400).send("Order अपडेट नहीं हुआ: " + err.message);
  }
});

app.post("/admin/logout", (req, res) => {
  req.session.destroy(() => {
    res.redirect("/admin/login");
  });
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {
  console.log("Sahil Portal Running on port " + PORT);
});
