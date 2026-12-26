# CampusPulse

Campus ki problems report, track aur resolve karne ka app.
Node.js, Express, EJS aur SQLite.

## Chalane ka tarika

1. Node.js 22 LTS ya naya version install karein.
2. Saari files PROJECT-FILES.txt wale folders mein rakhein.
3. Project folder mein terminal kholein:

       npm install

4. `.env.example` ki copy banakar naam `.env` rakhein.
5. `.env` mein `SESSION_SECRET` (32+ characters) aur `ADMIN_PASSWORD` (12+ characters) bharein.
   Secret banane ke liye:

       node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"

6. App start karein:

       npm start

7. Browser mein http://localhost:3000 kholein.

## Roles

- **Student:** register karke issue report, comment, support aur volunteer karta hai.
- **Staff:** pehle register karta hai, phir Admin page se admin use staff banata hai.
  Apne assigned issues ka status badalta hai.
- **Admin:** `.env` wale email aur password se login karta hai. Assign karta hai aur roles badalta hai.

Status: Reported -> Assigned -> In Progress -> Resolved (ya Rejected)

## Real college mein use se pehle

- HTTPS wale server par `NODE_ENV=production` ke saath chalayein.
- `data/` aur `uploads/` ka regular backup lein, aur hosting par permanent disk rakhein.
- Abhi email verification, password reset aur sirf college email se registration nahi hai.
- Saare logged-in users saare issues aur comments dekh sakte hain.

## Purana database

Pehle wale code se `data/campuspulse.db` bana ho to use hata dein (ya kahin aur rakh lein),
kyunki status values badal gayi hain.
