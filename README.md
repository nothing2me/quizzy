# Quizzy

Quizzy is a full-stack trivia application focused on Texas A&M University–Corpus Christi (TAMU-CC) and the surrounding Corpus Christi area. Players answer timed multiple-choice questions, receive immediate feedback, and view their results at the end of each quiz.

Registered users can also save their quiz attempts, view personal statistics, and compare scores on a leaderboard.

**Live Application:** https://quizzy-2026.vercel.app/

**GitHub Repository:** https://github.com/nothing2me/quizzy

## Features

- Multiple-choice trivia questions with a 20-second timer per question.
- Immediate feedback for correct and incorrect answers.
- Score tracking and end-of-quiz results.
- Account registration, login, logout, and persistent sessions.
- Saved quiz attempts and answer reviews for registered users.
- Personal statistics, including total attempts and accuracy.
- Leaderboard rankings based on players' best quiz attempts.
- Responsive navigation and page layouts.

## Technologies

| Component | Technologies |
|---|---|
| Frontend | React, Vite, React Router |
| Backend | Node.js, Express |
| Database | PostgreSQL |
| Authentication | Express Session, bcryptjs, PostgreSQL session storage |
| Deployment | Vercel (public application) |

The React frontend communicates with the Express REST API to retrieve questions, validate answers, authenticate users, and manage quiz results. PostgreSQL stores application data, including users, questions, answer choices, and completed quiz attempts.

## Local Setup Instructions

### Prerequisites

- Node.js 20.19+ or 22.12+
- PostgreSQL
- Git

### 1. Clone the repository

```bash
git clone https://github.com/nothing2me/quizzy.git
cd quizzy
```

### 2. Install dependencies

```bash
npm install
```

### 3. Configure PostgreSQL

Create a PostgreSQL database named `quizzy_dev`.

Create a `.env` file in the project root:

```env
DATABASE_URL=postgresql://postgres:YOUR_PASSWORD@localhost:5432/quizzy_dev
SESSION_SECRET=REPLACE_WITH_A_LONG_RANDOM_SECRET
```

Replace `YOUR_PASSWORD` with your PostgreSQL password and use a securely generated random value for `SESSION_SECRET`.

Do not commit the `.env` file to GitHub.

### 4. Initialize the database

```bash
npm run db:setup
```

This command executes the SQL schema and seed files to create the database tables and insert the initial question data.

### 5. Start the backend

```bash
npm run api
```

The Express API runs at `http://localhost:3001` by default.

### 6. Start the frontend

Open a second terminal:

```bash
npm run dev
```

Open the local URL displayed by Vite, normally:

http://localhost:5173/

### 7. Verify the connection

Open:

http://localhost:3001/api/health

A successful response looks like:

```json
{
  "status": "ok",
  "database": "connected"
}
```

### Other Commands

| Command | Description |
|---|---|
| `npm run dev` | Start the Vite development server |
| `npm run api` | Start the Express backend |
| `npm run db:setup` | Apply database schema and seed data |
| `npm run build` | Build the React application |
| `npm run lint` | Run the code linter |
| `npm run preview` | Preview a production frontend build |

## API Documentation

The Express REST API uses the `/api` prefix. Most endpoints exchange JSON data.

### Authentication

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/auth/me` | Retrieve the currently authenticated user, or `null` |
| POST | `/api/auth/register` | Create an account and establish a session |
| POST | `/api/auth/login` | Authenticate an existing user |
| POST | `/api/auth/logout` | Destroy the current session |

**Registration request**

```json
{
  "email": "player@example.com",
  "displayName": "PlayerOne",
  "password": "examplePassword123"
}
```

A successful registration returns HTTP `201` with the user's public account information.

**Login request**

```json
{
  "email": "player@example.com",
  "password": "examplePassword123"
}
```

Successful login returns the authenticated user's ID, email, and display name. Invalid credentials return HTTP `401`.

Authentication uses server-side sessions and HTTP cookies. Passwords are hashed using bcryptjs rather than stored as plaintext.

### Questions and Gameplay

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/question-sets` | List available question sets |
| GET | `/api/question-sets/:setId/questions` | Retrieve questions and answer choices |
| POST | `/api/questions/:questionId/answers` | Check whether a selected answer is correct |

**Answer validation request**

```json
{
  "choiceId": "CHOICE_ID"
}
```

**Example response**

```json
{
  "isCorrect": true
}
```

The questions endpoint does not reveal which answers are correct. Answer validation occurs on the backend.

### Attempts and Statistics

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/attempts` | Save and score a completed quiz attempt; login required |
| GET | `/api/me/stats` | Retrieve personal statistics and recent attempts; login required |
| GET | `/api/leaderboard?setId=corpus-cc&limit=10` | Retrieve leaderboard rankings |

**Save attempt request structure**

```json
{
  "questionSetId": "corpus-cc",
  "answers": [
    {
      "questionId": "QUESTION_ID",
      "choiceId": "CHOICE_ID"
    }
  ]
}
```

The `answers` array must contain one entry for every question in the selected question set. A `choiceId` of `null` represents an unanswered question, such as when the timer expires.

On a successful request, the backend calculates the score, records the attempt and individual answers in PostgreSQL, and returns a result containing the score, accuracy, and answer review.

The leaderboard displays each user's best attempt for the requested question set.

### System Health

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/health` | Check API availability and PostgreSQL connectivity |

### Common HTTP Responses

| Status | Meaning |
|---|---|
| 200 | Successful request |
| 201 | Resource created successfully |
| 204 | Successful logout with no response body |
| 400 | Invalid or missing request data |
| 401 | Authentication required or invalid credentials |
| 404 | Requested resource not found |
| 409 | Conflict, such as an email already registered |
| 500 | Internal server error |

## User Roles and Workflows

Quizzy provides two primary user experiences: guests and registered users.

### Guest Player

Guests can access the application without creating an account.

**Workflow:**
1. Open Quizzy.
2. Navigate to the Play page.
3. Answer multiple-choice trivia questions within the time limit.
4. Receive feedback after selecting an answer.
5. View the final score and results.
6. Replay the quiz if desired.

Guest attempts are not saved to a user account.

### Registered Player

Registered players can access the same gameplay features with additional account functionality.

**Workflow:**
1. Register with an email, display name, and password, or log in to an existing account.
2. Play a trivia quiz.
3. Submit completed quiz results for storage.
4. Visit the Profile page to review statistics and recent attempts.
5. View the Leaderboard to compare scores with other players.
6. Log out when finished.

Registered users maintain their authentication sessions through browser session cookies.

Quizzy does not currently implement a separate administrator role.

## AI Assistance Disclosure

AI tools, including ChatGPT, were used to support the development of Quizzy.

### Andrew Tamez
ChatGPT was used to help explain React concepts, assist with implementing and debugging frontend authentication, resolve Git merge conflicts, improve CSS styling, and prepare project documentation. Suggestions were reviewed and tested before being incorporated into the application.  

### Jacob Zimmerhanzel  
AI was used to help explain existing code so I could figure out how to use it for my portions of the frontend code.

### Noah Wilborn
AI was used to help explain project concept and understand how to develop its foundations, it also helped with bug fixing and resolving various sorts of friction with github, postgresql, and other supporting technologies.

### Bryce Spicer
AI was used as a resource for understanding React, exploring implementation approaches, and troubleshooting issues with gameplay and database integration. I reviewed and implemented the suggested code changes and tested the functionality locally before committing my work.

The team remains responsible for reviewing, integrating, and testing all project code and documentation.

## Team Members

- Noah Wilborn
- Andrew Tamez
- Bryce Spicer
- Jacob Zimmerhanzel

## Future Improvements

Potential future enhancements include additional trivia categories, difficulty levels, expanded question sets, and more advanced gameplay mechanics.
