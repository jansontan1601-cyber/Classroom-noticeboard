# Classroom Noticeboard
Private classroom social board. Static HTML/CSS/JavaScript with Supabase Auth and Postgres, hosted on Vercel.
## Setup
The dedicated project has the migration in supabase/classroom_noticeboard.sql already applied. The HTML uses the public project URL and publishable key only. Never place a service-role key in this repository.
For a fresh project, apply the SQL and privately insert exactly one pre-approved initial administrator email into public.class_invites using the Supabase SQL editor. Configure Auth email confirmation and allowed redirect/site URLs for the production URL. The first invited, verified account to sign in becomes administrator. Other emails are rejected by the signup guard until approved in the admin interface. Removing approval prevents new registrations; suspend existing members separately.
Students choose an avatar and nickname, create posts and comments, tag classmates with @username, and react with emojis. Admins can pin, delete, resolve reports and suspend users. No public feed, chat or personal email directory.
## Development
Serve index.html over HTTP (e.g. python -m http.server). For production set the Auth Site URL to the Vercel production domain and ensure the email provider is configured. For classmates outside the Supabase organization, configure a dedicated SMTP sender if the default service restricts delivery.
Feed displays up to 100 latest/pinned posts and 1000 comments/reactions. Refresh to see changes. Mentions are highlighted text, not push notifications. Never post personal contact information or other sensitive details.
