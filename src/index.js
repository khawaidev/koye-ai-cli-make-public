/**
 * KOYE Make-Public Server
 * 
 * Purpose:
 * Give temporary HTTPS URLs to assets that exist locally on the CLI user's machine,
 * so external APIs (like image editing, 3D processing) can access them.
 * 
 * The CLI uploads files here, gets a temporary public URL, uses it with external APIs,
 * then the file is automatically cleaned up after expiration.
 */

import { createClient } from '@supabase/supabase-js';
import cors from 'cors';
import dotenv from 'dotenv';
import express from 'express';
import jwt from 'jsonwebtoken';
import morgan from 'morgan';
import multer from 'multer';
import path from 'path';
import { v4 as uuidv4 } from 'uuid';

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3003;

// Supabase client
const supabase = createClient(
    process.env.SUPABASE_URL,
    process.env.SUPABASE_SERVICE_ROLE_KEY
);

// Multer for file uploads
const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
        fileSize: (parseInt(process.env.MAX_FILE_SIZE_MB) || 50) * 1024 * 1024
    }
});

// In-memory store for file metadata (in production, use Redis or DB)
const fileMetadata = new Map();

// Middleware
app.use(cors());
app.use(express.json());
app.use(morgan('dev'));

// ============== AUTH MIDDLEWARE ==============

const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({
            success: false,
            error: 'Authentication required'
        });
    }

    jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
        if (err) {
            return res.status(403).json({
                success: false,
                error: 'Invalid or expired token'
            });
        }
        req.user = user;
        next();
    });
};

// ============== FILE UPLOAD / EXPOSE ==============

/**
 * Upload a local file to get a temporary public URL
 * 
 * POST /expose
 * form-data:
 *   - file: the file to upload
 *   - project_id: (optional) project identifier
 *   - original_path: (optional) original local path for reference
 */
app.post('/expose', authenticateToken, upload.single('file'), async (req, res) => {
    try {
        if (!req.file) {
            return res.status(400).json({
                success: false,
                error: 'No file provided'
            });
        }

        const { project_id, original_path } = req.body;
        const file = req.file;
        const fileId = uuidv4();
        const ext = path.extname(file.originalname) || '.bin';
        const storagePath = `temp/${req.user.user_id}/${fileId}${ext}`;

        // Upload to Supabase Storage
        const bucket = process.env.STORAGE_BUCKET || 'cli-temp-assets';

        const { data, error } = await supabase.storage
            .from(bucket)
            .upload(storagePath, file.buffer, {
                contentType: file.mimetype,
                upsert: false
            });

        if (error) {
            console.error('Storage upload error:', error);
            return res.status(500).json({
                success: false,
                error: 'Failed to upload file'
            });
        }

        // Get public URL
        const { data: urlData } = supabase.storage
            .from(bucket)
            .getPublicUrl(storagePath);

        const expirationSeconds = parseInt(process.env.FILE_EXPIRATION_SECONDS) || 600;
        const expiresAt = new Date(Date.now() + expirationSeconds * 1000);

        // Store metadata for cleanup
        fileMetadata.set(fileId, {
            id: fileId,
            user_id: req.user.user_id,
            project_id,
            original_path,
            storage_path: storagePath,
            public_url: urlData.publicUrl,
            content_type: file.mimetype,
            size: file.size,
            created_at: new Date(),
            expires_at: expiresAt
        });

        // Schedule cleanup
        setTimeout(() => {
            cleanupFile(fileId, storagePath, bucket);
        }, expirationSeconds * 1000);

        res.json({
            success: true,
            file_id: fileId,
            public_url: urlData.publicUrl,
            expires_in: expirationSeconds,
            expires_at: expiresAt.toISOString()
        });

    } catch (error) {
        console.error('Expose file error:', error);
        res.status(500).json({
            success: false,
            error: 'Failed to expose file'
        });
    }
});

/**
 * Get info about an exposed file
 */
app.get('/files/:fileId', authenticateToken, (req, res) => {
    const { fileId } = req.params;
    const metadata = fileMetadata.get(fileId);

    if (!metadata) {
        return res.status(404).json({
            success: false,
            error: 'File not found or expired'
        });
    }

    // Check ownership
    if (metadata.user_id !== req.user.user_id) {
        return res.status(403).json({
            success: false,
            error: 'Access denied'
        });
    }

    res.json({
        success: true,
        file: {
            id: metadata.id,
            public_url: metadata.public_url,
            content_type: metadata.content_type,
            size: metadata.size,
            expires_at: metadata.expires_at.toISOString(),
            original_path: metadata.original_path
        }
    });
});

/**
 * Manually delete an exposed file
 */
app.delete('/files/:fileId', authenticateToken, async (req, res) => {
    try {
        const { fileId } = req.params;
        const metadata = fileMetadata.get(fileId);

        if (!metadata) {
            return res.status(404).json({
                success: false,
                error: 'File not found or already expired'
            });
        }

        // Check ownership
        if (metadata.user_id !== req.user.user_id) {
            return res.status(403).json({
                success: false,
                error: 'Access denied'
            });
        }

        const bucket = process.env.STORAGE_BUCKET || 'cli-temp-assets';
        await cleanupFile(fileId, metadata.storage_path, bucket);

        res.json({
            success: true,
            message: 'File deleted'
        });

    } catch (error) {
        console.error('Delete file error:', error);
        res.status(500).json({
            success: false,
            error: 'Failed to delete file'
        });
    }
});

/**
 * List all exposed files for the user
 */
app.get('/files', authenticateToken, (req, res) => {
    const userFiles = [];

    for (const [_, metadata] of fileMetadata) {
        if (metadata.user_id === req.user.user_id) {
            userFiles.push({
                id: metadata.id,
                public_url: metadata.public_url,
                content_type: metadata.content_type,
                size: metadata.size,
                expires_at: metadata.expires_at.toISOString(),
                original_path: metadata.original_path
            });
        }
    }

    res.json({
        success: true,
        files: userFiles
    });
});

// ============== CLEANUP ==============

async function cleanupFile(fileId, storagePath, bucket) {
    try {
        // Delete from storage
        const { error } = await supabase.storage
            .from(bucket)
            .remove([storagePath]);

        if (error) {
            console.error(`Failed to delete file ${fileId} from storage:`, error);
        } else {
            console.log(`Cleaned up expired file: ${fileId}`);
        }

        // Remove metadata
        fileMetadata.delete(fileId);

    } catch (error) {
        console.error(`Cleanup error for file ${fileId}:`, error);
    }
}

// Periodic cleanup of any orphaned files (runs every 5 minutes)
setInterval(() => {
    const now = new Date();
    const bucket = process.env.STORAGE_BUCKET || 'cli-temp-assets';

    for (const [fileId, metadata] of fileMetadata) {
        if (metadata.expires_at < now) {
            cleanupFile(fileId, metadata.storage_path, bucket);
        }
    }
}, 5 * 60 * 1000);

// ============== SIGNED URLS (Alternative to public) ==============

/**
 * Get a signed URL for a file (for private buckets)
 */
app.post('/signed-url', authenticateToken, upload.single('file'), async (req, res) => {
    try {
        if (!req.file) {
            return res.status(400).json({
                success: false,
                error: 'No file provided'
            });
        }

        const file = req.file;
        const fileId = uuidv4();
        const ext = path.extname(file.originalname) || '.bin';
        const storagePath = `signed/${req.user.user_id}/${fileId}${ext}`;
        const bucket = process.env.STORAGE_BUCKET || 'cli-temp-assets';

        // Upload to storage
        const { error: uploadError } = await supabase.storage
            .from(bucket)
            .upload(storagePath, file.buffer, {
                contentType: file.mimetype,
                upsert: false
            });

        if (uploadError) {
            return res.status(500).json({
                success: false,
                error: 'Failed to upload file'
            });
        }

        // Create signed URL
        const expirationSeconds = parseInt(process.env.FILE_EXPIRATION_SECONDS) || 600;

        const { data: signedData, error: signError } = await supabase.storage
            .from(bucket)
            .createSignedUrl(storagePath, expirationSeconds);

        if (signError) {
            return res.status(500).json({
                success: false,
                error: 'Failed to create signed URL'
            });
        }

        // Store for cleanup
        fileMetadata.set(fileId, {
            id: fileId,
            user_id: req.user.user_id,
            storage_path: storagePath,
            created_at: new Date(),
            expires_at: new Date(Date.now() + expirationSeconds * 1000)
        });

        // Schedule cleanup
        setTimeout(() => {
            cleanupFile(fileId, storagePath, bucket);
        }, expirationSeconds * 1000);

        res.json({
            success: true,
            file_id: fileId,
            signed_url: signedData.signedUrl,
            expires_in: expirationSeconds
        });

    } catch (error) {
        console.error('Signed URL error:', error);
        res.status(500).json({
            success: false,
            error: 'Failed to create signed URL'
        });
    }
});

// ============== HEALTH CHECK ==============

app.get('/health', (req, res) => {
    res.json({
        status: 'ok',
        service: 'koye-make-public-server',
        version: '1.0.0',
        active_files: fileMetadata.size,
        timestamp: new Date().toISOString()
    });
});

// Start server
app.listen(PORT, () => {
    console.log(`🚀 KOYE Make-Public Server running on port ${PORT}`);
    console.log(`   Health: http://localhost:${PORT}/health`);
    console.log(`   Expose: POST http://localhost:${PORT}/expose`);
});
