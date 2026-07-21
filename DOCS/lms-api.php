<?php
/**
 * Plugin Name: Podar LMS Secure Custom API
 * Description: Secure custom REST API for Podar LMS mobile app - login, enrolled courses, curriculum, lessons, quizzes, assignments.
 * Version: 5.0.0
 * Author: Podar Dev Team
 */

if (!defined('ABSPATH')) exit;

class Podar_LMS_Secure_API {

    private $namespace = 'podar-api/v1';

    public function __construct() {
        add_action('rest_api_init', array($this, 'register_routes'));
    }

    public function register_routes() {
        // Auth
        register_rest_route($this->namespace, '/login', array(
            'methods' => 'POST',
            'callback' => array($this, 'handle_login'),
            'permission_callback' => '__return_true',
        ));

        // Enrolled courses
        register_rest_route($this->namespace, '/enrolled-courses', array(
            'methods' => 'GET',
            'callback' => array($this, 'get_enrolled_courses'),
            'permission_callback' => array($this, 'validate_token'),
        ));

        // Course curriculum (sections + lessons)
        register_rest_route($this->namespace, '/curriculum', array(
            'methods' => 'GET',
            'callback' => array($this, 'get_curriculum'),
            'permission_callback' => array($this, 'validate_token'),
        ));

        // Single lesson detail
        register_rest_route($this->namespace, '/lesson', array(
            'methods' => 'GET',
            'callback' => array($this, 'get_lesson'),
            'permission_callback' => array($this, 'validate_token'),
        ));

        // Quiz detail + questions
        register_rest_route($this->namespace, '/quiz', array(
            'methods' => 'GET',
            'callback' => array($this, 'get_quiz'),
            'permission_callback' => array($this, 'validate_token'),
        ));

        // Submit quiz answers
        register_rest_route($this->namespace, '/quiz/submit', array(
            'methods' => 'POST',
            'callback' => array($this, 'submit_quiz'),
            'permission_callback' => array($this, 'validate_token'),
        ));

        // Assignment detail
        register_rest_route($this->namespace, '/assignment', array(
            'methods' => 'GET',
            'callback' => array($this, 'get_assignment'),
            'permission_callback' => array($this, 'validate_token'),
        ));

        // Mark lesson complete
        register_rest_route($this->namespace, '/lesson/complete', array(
            'methods' => 'POST',
            'callback' => array($this, 'mark_lesson_complete'),
            'permission_callback' => array($this, 'validate_token'),
        ));

        // DEBUG — dump all user meta
        register_rest_route($this->namespace, '/debug-meta', array(
            'methods' => 'GET',
            'callback' => array($this, 'debug_user_meta'),
            'permission_callback' => array($this, 'validate_token'),
        ));

        // Certificates
        register_rest_route($this->namespace, '/certificates', array(
            'methods' => 'GET',
            'callback' => array($this, 'get_certificates'),
            'permission_callback' => array($this, 'validate_token'),
        ));

        // DEBUG — dump quiz internals
        register_rest_route($this->namespace, '/debug-quiz', array(
            'methods' => 'GET',
            'callback' => array($this, 'debug_quiz'),
            'permission_callback' => array($this, 'validate_token'),
        ));

        // DEBUG — diagnose missing lessons for a course
        register_rest_route($this->namespace, '/debug-curriculum', array(
            'methods' => 'GET',
            'callback' => array($this, 'debug_curriculum'),
            'permission_callback' => array($this, 'validate_token'),
        ));

        // DEBUG — dump raw meta for a specific lesson
        register_rest_route($this->namespace, '/debug-lesson', array(
            'methods' => 'GET',
            'callback' => array($this, 'debug_lesson'),
            'permission_callback' => array($this, 'validate_token'),
        ));

        // Course progress
        register_rest_route($this->namespace, '/progress', array(
            'methods' => 'GET',
            'callback' => array($this, 'get_progress'),
            'permission_callback' => array($this, 'validate_token'),
        ));
    }

    // ── Encryption helpers ──────────────────────────────
    private function encrypt_token($data) {
        $key = hash('sha256', AUTH_KEY);
        $iv  = substr(hash('sha256', AUTH_SALT), 0, 16);
        return openssl_encrypt($data, 'AES-256-CBC', $key, 0, $iv);
    }

    private function decrypt_token($data) {
        $key = hash('sha256', AUTH_KEY);
        $iv  = substr(hash('sha256', AUTH_SALT), 0, 16);
        return openssl_decrypt($data, 'AES-256-CBC', $key, 0, $iv);
    }

    // ── 1. LOGIN ────────────────────────────────────────
    public function handle_login(WP_REST_Request $request) {
        $username = sanitize_text_field($request->get_param('username'));
        $password = $request->get_param('password');

        if (empty($username) || empty($password)) {
            return new WP_Error('missing_fields', 'Username and password required.', array('status' => 400));
        }

        $user = wp_authenticate($username, $password);
        if (is_wp_error($user)) {
            return new WP_Error('invalid_credentials', 'Invalid username or password.', array('status' => 401));
        }

        $expiry = time() + (DAY_IN_SECONDS * 7);
        $payload = array('user_id' => $user->ID, 'expiry' => $expiry);
        $token = base64_encode($this->encrypt_token(json_encode($payload)));

        return rest_ensure_response(array(
            'status'       => 'success',
            'token'        => $token,
            'user_id'      => $user->ID,
            'user_display' => $user->display_name,
            'user_email'   => $user->user_email,
        ));
    }

    // ── 2. TOKEN VALIDATION ────────────────────────────
    public function validate_token(WP_REST_Request $request) {
        $auth_header = $request->get_header('Authorization');
        if (!$auth_header || strpos($auth_header, 'Bearer ') !== 0) return false;

        $token = substr($auth_header, 7);
        $decrypted = $this->decrypt_token(base64_decode($token));
        if (!$decrypted) return false;

        $payload = json_decode($decrypted, true);
        if (empty($payload['user_id']) || empty($payload['expiry']) || time() > $payload['expiry']) return false;

        $request->set_param('authenticated_user_id', $payload['user_id']);
        return true;
    }

    // ── 3. ENROLLED COURSES ────────────────────────────
    public function get_enrolled_courses(WP_REST_Request $request) {
        $user_id = $request->get_param('authenticated_user_id');
        global $wpdb;

        // Merge enrolled courses from all known MasterStudy storage formats.
        // Different site/plugin versions populate different meta keys.
        $course_ids = $this->get_user_enrolled_course_ids($user_id);

        if (empty($course_ids)) {
            return rest_ensure_response(array('user_id' => $user_id, 'courses' => array()));
        }

        $courses = array();
        foreach (array_keys($course_ids) as $course_id) {
            $post = get_post($course_id);
            if (!$post || $post->post_type !== 'stm-courses') continue;

            // Build a fake $item for the shared code below
            $item = array('course_id' => $course_id);

            $thumbnail = get_the_post_thumbnail_url($course_id, 'medium');
            $lesson_count = $this->get_course_lesson_count($course_id);
            $completed_count = $wpdb->get_var($wpdb->prepare(
                "SELECT COUNT(DISTINCT meta_key) FROM {$wpdb->usermeta}
                 WHERE user_id = %d AND meta_key LIKE %s",
                $user_id, 'stm_lms_course_started_%_' . $course_id
            ));
            $progress = ($lesson_count > 0) ? round((intval($completed_count) / $lesson_count) * 100) : 0;

            $courses[] = array(
                'course_id'     => $course_id,
                'title'         => esc_html($post->post_title),
                'excerpt'       => wp_strip_all_tags(get_the_excerpt($post)),
                'image'         => $thumbnail ?: '',
                'progress'      => !empty($progress) ? intval($progress) : 0,
                'status'        => isset($item['status']) ? sanitize_text_field($item['status']) : 'enrolled',
                'enrolled_date' => (function() use ($wpdb, $user_id, $course_id) {
                    $earliest = $wpdb->get_var($wpdb->prepare(
                        "SELECT MIN(meta_value) FROM {$wpdb->usermeta}
                         WHERE user_id = %d AND meta_key LIKE %s AND meta_value > 0",
                        $user_id, 'stm_lms_course_started_%_' . $course_id
                    ));
                    return $earliest ? date('Y-m-d', intval($earliest)) : '';
                })(),
                'lesson_count'  => $lesson_count,
            );
        }

        return rest_ensure_response(array('user_id' => $user_id, 'courses' => $courses));
    }

    private function get_user_enrolled_course_ids($user_id) {
        global $wpdb;

        $course_ids = array();

        // Strategy 1: Started lesson keys per course
        // Pattern: stm_lms_course_started_{lesson_id}_{course_id}
        $started_keys = $wpdb->get_col($wpdb->prepare(
            "SELECT meta_key FROM {$wpdb->usermeta}
             WHERE user_id = %d AND meta_key LIKE %s",
            $user_id,
            'stm_lms_course_started_%'
        ));

        foreach ($started_keys as $key) {
            $course_id = $this->parse_course_id_from_started_key($key);
            if ($course_id > 0) {
                $course_ids[$course_id] = true;
            }
        }

        // Strategy 2: MasterStudy stores full enrollment list for user
        // Common formats: array of IDs, associative array keyed by course_id, or serialized string.
        $user_courses = get_user_meta($user_id, 'stm_lms_user_courses', true);
        foreach ($this->extract_course_ids_from_value($user_courses) as $cid) {
            $course_ids[$cid] = true;
        }

        // Strategy 3: Per-course user meta keys
        // Common format: stm_lms_user_course_{course_id}
        $per_course_keys = $wpdb->get_col($wpdb->prepare(
            "SELECT meta_key FROM {$wpdb->usermeta}
             WHERE user_id = %d AND meta_key LIKE %s",
            $user_id,
            'stm_lms_user_course_%'
        ));

        foreach ($per_course_keys as $key) {
            $course_id = intval(str_replace('stm_lms_user_course_', '', $key));
            if ($course_id > 0) {
                $course_ids[$course_id] = true;
            }
        }

        // Strategy 4: Course post meta that contains enrolled user IDs.
        // Merge this too (not only as fallback) to avoid missing courses.
        $course_posts = $wpdb->get_col($wpdb->prepare(
            "SELECT post_id FROM {$wpdb->postmeta}
             WHERE meta_key = '_enrolled_user_ids'
             AND meta_value LIKE %s",
            '%i:' . $user_id . ';%'
        ));

        foreach ($course_posts as $cid) {
            $course_ids[intval($cid)] = true;
        }

        return $course_ids;
    }

    private function parse_course_id_from_started_key($meta_key) {
        if (strpos($meta_key, 'stm_lms_course_started_') !== 0) {
            return 0;
        }

        $suffix = str_replace('stm_lms_course_started_', '', $meta_key);
        $parts = explode('_', $suffix);
        if (count($parts) < 2) {
            return 0;
        }

        return intval(end($parts));
    }

    private function extract_course_ids_from_value($value) {
        $ids = array();

        if (empty($value)) {
            return $ids;
        }

        if (is_string($value)) {
            $maybe_unserialized = maybe_unserialize($value);
            if ($maybe_unserialized !== $value) {
                $value = $maybe_unserialized;
            }
        }

        if (is_numeric($value)) {
            $cid = intval($value);
            if ($cid > 0) {
                $ids[$cid] = true;
            }
            return array_keys($ids);
        }

        if (!is_array($value)) {
            return array_keys($ids);
        }

        foreach ($value as $k => $v) {
            if (is_numeric($k) && intval($k) > 0 && !is_array($v)) {
                // Covers arrays like [123, 124] where keys are 0..n and values are course IDs.
                $candidate_from_value = intval($v);
                if ($candidate_from_value > 0) {
                    $ids[$candidate_from_value] = true;
                }
            }

            if (is_numeric($k) && intval($k) > 0 && is_array($v)) {
                // Covers arrays keyed by course_id => details.
                $ids[intval($k)] = true;
            }

            if (is_array($v)) {
                // Covers nested structures where course_id appears as a field.
                if (isset($v['course_id']) && intval($v['course_id']) > 0) {
                    $ids[intval($v['course_id'])] = true;
                }
            }
        }

        return array_keys($ids);
    }

    private function get_course_lesson_count($course_id) {
        // Reuse the same logic that builds the curriculum, so the
        // enrolled-courses list and the curriculum screen always agree.
        // Passing null user_id since we only need IDs/counts here, not
        // per-user completion state.
        $sections = $this->build_curriculum_sections($course_id, null);
        $count = 0;
        foreach ($sections as $section) {
            $count += count($section['lessons']);
        }
        return $count;
    }

    // ── 4. CURRICULUM ──────────────────────────────────
    public function get_curriculum(WP_REST_Request $request) {
        $course_id = intval($request->get_param('course_id'));
        $user_id   = $request->get_param('authenticated_user_id');

        if (!$course_id) {
            return new WP_Error('missing_param', 'course_id is required.', array('status' => 400));
        }

        $sections = $this->build_curriculum_sections($course_id, $user_id);

        $course_post = get_post($course_id);
        return rest_ensure_response(array(
            'course_id'    => $course_id,
            'course_title' => $course_post ? esc_html($course_post->post_title) : '',
            'sections'     => $sections,
            '_debug_strategy' => count($sections) > 0 ? 'found' : 'all_failed',
        ));
    }

    // Builds the sections/lessons array for a course. $user_id may be null
    // when only counts/IDs are needed (e.g. from get_course_lesson_count);
    // build_lesson_item() handles a null user_id by simply reporting
    // completed=false rather than failing.
    private function build_curriculum_sections($course_id, $user_id) {
        $sections = array();
        $seen_lesson_ids = array();

        // ── Strategy 0: MasterStudy's real curriculum storage on this site —
        // dedicated custom tables, NOT post meta or post_parent relationships.
        // {prefix}stm_lms_curriculum_sections: id, title, course_id, order
        // {prefix}stm_lms_curriculum_materials: id, post_id, post_type, section_id, order
        // Confirmed via direct DB inspection to hold the exact sections shown
        // on the website. This is authoritative when present, so it runs
        // first and later strategies only fill gaps it doesn't cover.
        global $wpdb;
        $sections_table   = $wpdb->prefix . 'stm_lms_curriculum_sections';
        $materials_table  = $wpdb->prefix . 'stm_lms_curriculum_materials';

        $curriculum_sections = $wpdb->get_results($wpdb->prepare(
            "SELECT id, title, `order` FROM {$sections_table}
             WHERE course_id = %d ORDER BY `order` ASC",
            $course_id
        ));

        foreach ($curriculum_sections as $sec) {
            $section_title = !empty($sec->title) ? sanitize_text_field($sec->title) : 'Section';
            $materials = $wpdb->get_results($wpdb->prepare(
                "SELECT post_id, post_type, `order` FROM {$materials_table}
                 WHERE section_id = %d ORDER BY `order` ASC",
                $sec->id
            ));

            $lessons = array();
            foreach ($materials as $mat) {
                $lesson_id = intval($mat->post_id);
                if ($lesson_id <= 0 || isset($seen_lesson_ids[$lesson_id])) continue;
                $lesson_item = $this->build_lesson_item($lesson_id, $user_id, $course_id);
                if (!$lesson_item) continue;
                $lessons[] = $lesson_item;
                $seen_lesson_ids[$lesson_id] = true;
            }
            $sections[] = array('title' => $section_title, 'lessons' => $lessons);
        }

        // ── Strategy 1: Standard 'curriculum' meta (old MasterStudy format)
        // Structure: [ ['title'=>'Section 1', 'lessons'=>[101,102,103]], ... ]
        $curriculum_meta = get_post_meta($course_id, 'curriculum', true);
        if (!empty($curriculum_meta) && is_array($curriculum_meta)) {
            foreach ($curriculum_meta as $section) {
                $section_title = $this->extract_section_title($section);
                $lessons = array();
                $section_lesson_ids = array();
                $this->collect_lesson_ids_from_structure($section, $section_lesson_ids);
                foreach (array_keys($section_lesson_ids) as $lesson_id) {
                    if (isset($seen_lesson_ids[$lesson_id])) continue;
                    $lesson_item = $this->build_lesson_item($lesson_id, $user_id, $course_id);
                    if (!$lesson_item) continue;
                    $lessons[] = $lesson_item;
                    $seen_lesson_ids[$lesson_id] = true;
                }
                $sections[] = array('title' => $section_title, 'lessons' => $lessons);
            }
        }

        // ── Strategy 2: Newer MasterStudy stores sections as 'stm-course-sections' posts
        // linked to the course via post_meta 'course_id' or post_parent
        // Try querying section posts that belong to this course.
        // This runs even when Strategy 1 found some data, because the first source can be partial.
        $section_posts = get_posts(array(
            'post_type'      => array('stm-course-sections', 'section', 'stm_lms_sections', 'stm-course-section'),
            'post_status'    => 'any',
            'posts_per_page' => -1,
            'orderby'        => 'menu_order',
            'order'          => 'ASC',
            'meta_query'     => array(
                array('key' => 'course_id', 'value' => $course_id, 'compare' => '='),
            ),
        ));

        // Also try post_parent relationship.
        if (empty($section_posts)) {
            $section_posts = get_posts(array(
                'post_type'      => array('stm-course-sections', 'section', 'stm_lms_sections', 'stm-course-section'),
                'post_status'    => 'any',
                'post_parent'    => $course_id,
                'posts_per_page' => -1,
                'orderby'        => 'menu_order',
                'order'          => 'ASC',
            ));
        }

        foreach ($section_posts as $section_post) {
            $section_title = !empty($section_post->post_title) ? esc_html($section_post->post_title) : 'Section';
            $lessons = array();
            $section_lesson_ids = array();

            // Collect lesson IDs from all common MasterStudy section layouts.
            $section_lessons = get_posts(array(
                'post_type'      => array('stm-lessons', 'stm-quizzes', 'stm-assignments', 'stm_lms_lessons', 'stm_lms_quizzes', 'stm_lms_assignments'),
                'post_status'    => 'any',
                'post_parent'    => $section_post->ID,
                'posts_per_page' => -1,
                'orderby'        => 'menu_order',
                'order'          => 'ASC',
            ));
            foreach ($section_lessons as $lesson_post) {
                $section_lesson_ids[intval($lesson_post->ID)] = true;
            }

            $meta_linked_lessons = get_posts(array(
                'post_type'      => array('stm-lessons', 'stm-quizzes', 'stm-assignments', 'stm_lms_lessons', 'stm_lms_quizzes', 'stm_lms_assignments'),
                'post_status'    => 'any',
                'posts_per_page' => -1,
                'orderby'        => 'menu_order',
                'order'          => 'ASC',
                'meta_query'     => array(
                    'relation' => 'OR',
                    array('key' => 'section_id', 'value' => $section_post->ID, 'compare' => '='),
                    array('key' => 'course_section_id', 'value' => $section_post->ID, 'compare' => '='),
                    array('key' => 'lesson_section_id', 'value' => $section_post->ID, 'compare' => '='),
                ),
            ));
            foreach ($meta_linked_lessons as $lesson_post) {
                $section_lesson_ids[intval($lesson_post->ID)] = true;
            }

            $section_meta = get_post_meta($section_post->ID);
            $this->collect_lesson_ids_from_structure($section_meta, $section_lesson_ids);

            foreach (array_keys($section_lesson_ids) as $lesson_id) {
                if (isset($seen_lesson_ids[$lesson_id])) continue;
                $lesson_item = $this->build_lesson_item($lesson_id, $user_id, $course_id);
                if (!$lesson_item) continue;
                $lessons[] = $lesson_item;
                $seen_lesson_ids[$lesson_id] = true;
            }
            if (!empty($lessons)) {
                $sections[] = array(
                    'title'   => $section_title,
                    'lessons' => $lessons,
                );
            }
        }

        // ── Strategy 3: Flat fallback — lessons directly parented to course
        $lessons_query = get_posts(array(
            'post_type'      => array('stm-lessons', 'stm-quizzes', 'stm-assignments', 'stm_lms_lessons', 'stm_lms_quizzes', 'stm_lms_assignments'),
            'post_status'    => 'any',
            'post_parent'    => $course_id,
            'posts_per_page' => -1,
            'orderby'        => 'menu_order',
            'order'          => 'ASC',
        ));
        $lessons = array();
        foreach ($lessons_query as $lesson_post) {
            if (isset($seen_lesson_ids[intval($lesson_post->ID)])) continue;
            $lesson_item = $this->build_lesson_item($lesson_post->ID, $user_id, $course_id);
            if (!$lesson_item) continue;
            $lessons[] = $lesson_item;
            $seen_lesson_ids[intval($lesson_post->ID)] = true;
        }
        if (!empty($lessons)) {
            $sections[] = array('title' => 'Course Content', 'lessons' => $lessons);
        }

        // ── Strategy 4: Use stm_lms_course_started_{lesson_id}_{course_id} keys
        // This is how MasterStudy actually tracks lesson membership on this site
        global $wpdb;
        $pattern = 'stm_lms_course_started_%_' . $course_id;
        $meta_keys = $wpdb->get_col($wpdb->prepare(
            "SELECT DISTINCT meta_key FROM {$wpdb->usermeta}
             WHERE meta_key LIKE %s",
            $pattern
        ));

        $lesson_ids = array();
        foreach ($meta_keys as $key) {
            // Pattern: stm_lms_course_started_{lesson_id}_{course_id}
            $suffix = str_replace('stm_lms_course_started_', '', $key);
            $parts  = explode('_', $suffix);
            // Remove last element (course_id), rest joined = lesson_id
            array_pop($parts);
            $lesson_id = intval(implode('_', $parts));
            if ($lesson_id > 0) $lesson_ids[$lesson_id] = true;
        }

        $lessons = array();
        foreach (array_keys($lesson_ids) as $lid) {
            if (isset($seen_lesson_ids[$lid])) continue;
            $lesson_post = get_post($lid);
            if (!$lesson_post) continue;
            if (!$this->is_course_lesson_post_type($lesson_post->post_type)) continue;
            $lesson_item = $this->build_lesson_item($lid, $user_id, $course_id);
            if (!$lesson_item) continue;
            $lessons[] = $lesson_item;
            $seen_lesson_ids[$lid] = true;
        }
        if (!empty($lessons)) {
            $sections[] = array('title' => 'Course Content', 'lessons' => $lessons);
        }

        // ── Strategy 5: DISABLED — matching lessons by course_id/stm_lms_course_id
        // meta (numeric OR title-string) was confirmed to pull in generic
        // templated decoy content ("X - Introduction / Core Concepts /
        // Applications / Career Path", duplicated across unrelated courses)
        // rather than the real curriculum shown on the website. Leaving this
        // off until we find the actual storage location (likely a custom
        // MasterStudy DB table — see debug_curriculum's custom_db_tables_found).
        /*
        $course_post_for_match = get_post($course_id);
        $match_values = array((string) $course_id);
        if ($course_post_for_match && !empty($course_post_for_match->post_title)) {
            $match_values[] = $course_post_for_match->post_title;
        }

        $post_types_for_match = array('stm-lessons', 'stm-quizzes', 'stm-assignments', 'stm_lms_lessons', 'stm_lms_quizzes', 'stm_lms_assignments');
        $post_type_placeholders = implode(',', array_fill(0, count($post_types_for_match), '%s'));
        $value_placeholders = implode(',', array_fill(0, count($match_values), '%s'));

        $query_args = array_merge($post_types_for_match, $match_values);

        $linked_lesson_ids = $wpdb->get_col($wpdb->prepare(
            "SELECT DISTINCT p.ID FROM {$wpdb->posts} p
             INNER JOIN {$wpdb->postmeta} pm ON p.ID = pm.post_id
             WHERE p.post_type IN ($post_type_placeholders)
               AND pm.meta_key IN ('course_id','stm_lms_course_id')
               AND pm.meta_value IN ($value_placeholders)",
            $query_args
        ));

        $lessons = array();
        $ordered_ids = array();
        foreach ($linked_lesson_ids as $lid) {
            $lid = intval($lid);
            if (isset($seen_lesson_ids[$lid])) continue;
            $order_val = get_post_meta($lid, 'order', true);
            $ordered_ids[$lid] = is_numeric($order_val) ? floatval($order_val) : 9999;
        }
        asort($ordered_ids);
        foreach (array_keys($ordered_ids) as $lid) {
            $lesson_item = $this->build_lesson_item($lid, $user_id, $course_id);
            if (!$lesson_item) continue;
            $lessons[] = $lesson_item;
            $seen_lesson_ids[$lid] = true;
        }
        if (!empty($lessons)) {
            $sections[] = array('title' => 'Course Content', 'lessons' => $lessons);
        }
        */

        return $sections;
    }

    private function build_lesson_item($lesson_id, $user_id, $course_id) {
        $lesson_id = intval($lesson_id);
        if ($lesson_id <= 0) return null;

        $lesson_post = get_post($lesson_id);
        if (!$lesson_post || !$this->is_course_lesson_post_type($lesson_post->post_type)) return null;

        $type      = $this->get_lesson_type($lesson_id, $lesson_post->post_type);
        $completed = $this->is_lesson_completed($user_id, $course_id, $lesson_id);
        $duration  = get_post_meta($lesson_id, 'lesson_duration', true);

        return array(
            'id'        => $lesson_id,
            'title'     => html_entity_decode(esc_html($lesson_post->post_title), ENT_QUOTES, 'UTF-8'),
            'type'      => $type,
            'duration'  => $duration ?: '',
            'completed' => $completed,
        );
    }

    private function is_course_lesson_post_type($post_type) {
        return in_array($post_type, array(
            'stm-lessons',
            'stm-quizzes',
            'stm-assignments',
            'stm_lms_lessons',
            'stm_lms_quizzes',
            'stm_lms_assignments',
            'lesson',
            'quiz',
            'assignment',
        ), true);
    }

    private function extract_section_title($section) {
        if (!is_array($section)) return 'Section';

        foreach (array('title', 'name', 'section_title', 'label') as $key) {
            if (!empty($section[$key])) {
                return sanitize_text_field($section[$key]);
            }
        }

        return 'Section';
    }

    private function collect_lesson_ids_from_structure($value, &$lesson_ids) {
        if (empty($value)) return;

        if (is_string($value)) {
            $maybe_unserialized = maybe_unserialize($value);
            if ($maybe_unserialized !== $value) {
                $value = $maybe_unserialized;
            }
        }

        if (is_numeric($value)) {
            $lesson_id = intval($value);
            if ($lesson_id > 0) {
                $lesson_post = get_post($lesson_id);
                if ($lesson_post && $this->is_course_lesson_post_type($lesson_post->post_type)) {
                    $lesson_ids[$lesson_id] = true;
                }
            }
            return;
        }

        if (!is_array($value)) return;

        foreach ($value as $key => $item) {
            if (is_numeric($key)) {
                $lesson_id = intval($key);
                if ($lesson_id > 0) {
                    $lesson_post = get_post($lesson_id);
                    if ($lesson_post && $this->is_course_lesson_post_type($lesson_post->post_type)) {
                        $lesson_ids[$lesson_id] = true;
                    }
                }
            }

            if (is_array($item) || is_string($item) || is_numeric($item)) {
                $this->collect_lesson_ids_from_structure($item, $lesson_ids);
            }

            if (is_array($item)) {
                foreach (array('id', 'lesson_id', 'post_id', 'content_id') as $id_key) {
                    if (!empty($item[$id_key]) && is_numeric($item[$id_key])) {
                        $lesson_id = intval($item[$id_key]);
                        $lesson_post = get_post($lesson_id);
                        if ($lesson_post && $this->is_course_lesson_post_type($lesson_post->post_type)) {
                            $lesson_ids[$lesson_id] = true;
                        }
                    }
                }
            }
        }
    }

    private function get_lesson_type($lesson_id, $post_type) {
        if ($post_type === 'stm-quizzes') return 'quiz';
        if ($post_type === 'stm-assignments') return 'assignment';
        // Real meta key on this site is just 'type' (values: 'video', 'text', etc.)
        $source = get_post_meta($lesson_id, 'type', true);
        if (empty($source)) $source = get_post_meta($lesson_id, 'lesson_video_type', true);
        if (empty($source)) $source = get_post_meta($lesson_id, 'source_type', true);
        if (!empty($source)) return strtolower($source);
        return 'lesson';
    }

    // Extract the video src URL out of MasterStudy's embed HTML snippet
    // stored in 'lesson_embed_ctx' (an <iframe> wrapped in a responsive div)
    private function extract_video_src_from_embed($embed_html) {
        if (empty($embed_html)) return '';
        if (preg_match('/<iframe[^>]+src=["\']([^"\']+)["\']/i', $embed_html, $matches)) {
            return esc_url_raw(html_entity_decode($matches[1]));
        }
        return '';
    }

    private function is_lesson_completed($user_id, $course_id, $lesson_id) {
        if (empty($user_id)) return false;
        // Old formats
        $completed = get_user_meta($user_id, "stm_lms_{$course_id}_completed", true);
        if (is_array($completed) && in_array($lesson_id, $completed)) return true;
        $completed2 = get_user_meta($user_id, "course_{$course_id}_lesson_{$lesson_id}_completed", true);
        if (!empty($completed2)) return true;
        // MasterStudy current format: key exists = lesson was started/completed
        // A lesson is "completed" when the started key has a value
        $started = get_user_meta($user_id, "stm_lms_course_started_{$lesson_id}_{$course_id}", true);
        return !empty($started);
    }

    // ── 5. LESSON DETAIL ───────────────────────────────
    public function get_lesson(WP_REST_Request $request) {
        $lesson_id = intval($request->get_param('lesson_id'));
        $course_id = intval($request->get_param('course_id'));
        $user_id   = $request->get_param('authenticated_user_id');

        if (!$lesson_id) {
            return new WP_Error('missing_param', 'lesson_id is required.', array('status' => 400));
        }

        $post = get_post($lesson_id);
        if (!$post) {
            return new WP_Error('not_found', 'Lesson not found.', array('status' => 404));
        }

        // Get all meta for this lesson
        // Real meta key on this site is 'type' (values: 'video', 'text', etc.)
        $source_type  = get_post_meta($lesson_id, 'type', true);
        if (empty($source_type)) {
            $source_type = get_post_meta($lesson_id, 'lesson_video_type', true) ?: get_post_meta($lesson_id, 'source_type', true);
        }
        $video_url    = '';

        // Check various plain-URL meta keys MasterStudy may use
        $possible_url_keys = array(
            'lesson_video_url', 'youtube_url', 'vimeo_url',
            'video_url', 'lesson_vimeo_url', 'lesson_youtube_url'
        );
        foreach ($possible_url_keys as $key) {
            $url = get_post_meta($lesson_id, $key, true);
            if (!empty($url)) { $video_url = esc_url($url); break; }
        }

        // This site stores the video as a full embed HTML snippet
        // (iframe wrapped in a responsive div) in 'lesson_embed_ctx'.
        // Extract the actual src URL out of it if we didn't find a plain URL above.
        if (empty($video_url)) {
            $embed_html = get_post_meta($lesson_id, 'lesson_embed_ctx', true);
            $extracted  = $this->extract_video_src_from_embed($embed_html);
            if (!empty($extracted)) {
                $video_url = $extracted;
                if (empty($source_type) || $source_type === 'text') {
                    $source_type = 'video';
                }
            }
        }

        $duration  = get_post_meta($lesson_id, 'lesson_duration', true);

        // Get lesson content - try multiple sources MasterStudy uses
        $content = '';

        // 1. Try lesson_content meta (MasterStudy PRO stores text content here)
        $lesson_content_meta = get_post_meta($lesson_id, 'lesson_content', true);
        if (!empty($lesson_content_meta)) {
            $content = wp_kses_post($lesson_content_meta);
        }

        // 2. Try post_content (standard WordPress content)
        if (empty($content) && !empty($post->post_content)) {
            // Check if it's Elementor content
            $elementor_data = get_post_meta($lesson_id, '_elementor_data', true);
            if (!empty($elementor_data)) {
                // Use Elementor's frontend to render
                if (class_exists('\Elementor\Plugin')) {
                    $content = \Elementor\Plugin::instance()->frontend->get_builder_content_for_display($lesson_id, true);
                }
            }
            // Fallback to standard content
            if (empty($content)) {
                $content = apply_filters('the_content', $post->post_content);
            }
        }

        // 3. Try excerpt as last resort
        if (empty($content) && !empty($post->post_excerpt)) {
            $content = wpautop($post->post_excerpt);
        }

        $completed = $this->is_lesson_completed($user_id, $course_id, $lesson_id);

        return rest_ensure_response(array(
            'lesson_id'    => $lesson_id,
            'course_id'    => $course_id,
            'title'        => html_entity_decode($post->post_title, ENT_QUOTES, 'UTF-8'),
            'type'         => $source_type ?: 'text',
            'video_url'    => $video_url,
            'duration'     => $duration ?: '',
            'content'      => $content,
            'excerpt'      => wp_strip_all_tags($post->post_excerpt),
            'completed'    => $completed,
        ));
    }

    // ── 6. QUIZ DETAIL ────────────────────────────────
    public function get_quiz(WP_REST_Request $request) {
        $quiz_id   = intval($request->get_param('quiz_id'));
        $course_id = intval($request->get_param('course_id'));
        $user_id   = $request->get_param('authenticated_user_id');

        if (!$quiz_id) {
            return new WP_Error('missing_param', 'quiz_id is required.', array('status' => 400));
        }

        $post = get_post($quiz_id);
        if (!$post) {
            return new WP_Error('not_found', 'Quiz not found.', array('status' => 404));
        }

        // Get questions — try multiple MasterStudy storage patterns
        $questions = array();

        // Pattern 1: 'questions' meta — can be array OR comma-separated string
        $question_ids = get_post_meta($quiz_id, 'questions', true);
        if (!empty($question_ids) && is_string($question_ids)) {
            // MasterStudy stores as "6168,6169,6170" — convert to array
            $question_ids = array_filter(array_map('trim', explode(',', $question_ids)));
        }

        // Pattern 2: questions stored as child posts of the quiz
        if (empty($question_ids) || !is_array($question_ids)) {
            $child_questions = get_posts(array(
                'post_type'      => array('stm-questions', 'stm_lms_question', 'question'),
                'post_status'    => 'any',
                'post_parent'    => $quiz_id,
                'posts_per_page' => -1,
                'orderby'        => 'menu_order',
                'order'          => 'ASC',
            ));
            if (!empty($child_questions)) {
                $question_ids = wp_list_pluck($child_questions, 'ID');
            }
        }

        // Pattern 3: questions stored via meta with quiz_id reference
        if (empty($question_ids) || !is_array($question_ids)) {
            global $wpdb;
            $child_questions = $wpdb->get_col($wpdb->prepare(
                "SELECT ID FROM {$wpdb->posts} p
                 INNER JOIN {$wpdb->postmeta} pm ON p.ID = pm.post_id
                 WHERE pm.meta_key = 'quiz_id' AND pm.meta_value = %d
                 AND p.post_type IN ('stm-questions','stm_lms_question','question')
                 AND p.post_status = 'publish'
                 ORDER BY p.menu_order ASC",
                $quiz_id
            ));
            if (!empty($child_questions)) {
                $question_ids = $child_questions;
            }
        }

        // Pattern 4: stm_lms stores questions under quiz post_parent in wp_posts
        if (empty($question_ids) || !is_array($question_ids)) {
            global $wpdb;
            $child_questions = $wpdb->get_col($wpdb->prepare(
                "SELECT ID FROM {$wpdb->posts}
                 WHERE post_parent = %d AND post_status = 'publish'
                 ORDER BY menu_order ASC",
                $quiz_id
            ));
            if (!empty($child_questions)) {
                $question_ids = $child_questions;
            }
        }

        if (!empty($question_ids) && is_array($question_ids)) {
            foreach ($question_ids as $q_id) {
                $q_id   = intval($q_id);
                $q_post = get_post($q_id);
                if (!$q_post) continue;

                $q_type    = get_post_meta($q_id, 'type', true) ?: 'single';
                $image_url = get_the_post_thumbnail_url($q_id, 'medium');

                // Try both 'answers' meta key and post content for answers
                $answers = get_post_meta($q_id, 'answers', true);
                // Some versions store as 'stm_lms_answers'
                if (empty($answers) || !is_array($answers)) {
                    $answers = get_post_meta($q_id, 'stm_lms_answers', true);
                }

                $formatted_answers = array();
                if (!empty($answers) && is_array($answers)) {
                    foreach ($answers as $idx => $answer) {
                        // MasterStudy stores correct flag as string "true"/"false" in 'isTrue' key
                        // Also fallback to 'is_true' and 'correct' keys
                        $is_correct = false;
                        if (isset($answer['isTrue'])) {
                            $is_correct = $answer['isTrue'] === 'true' || $answer['isTrue'] === true || $answer['isTrue'] === 1;
                        } elseif (isset($answer['is_true'])) {
                            $is_correct = $answer['is_true'] === 'true' || $answer['is_true'] === true || $answer['is_true'] === 1;
                        } elseif (isset($answer['correct'])) {
                            $is_correct = $answer['correct'] === 'true' || $answer['correct'] === true || $answer['correct'] === 1;
                        }

                        // Answer text is in 'text' key (MasterStudy current format)
                        // Fallback to 'answer' key (older format)
                        $answer_text = '';
                        if (isset($answer['text']) && $answer['text'] !== '') {
                            $answer_text = $answer['text'];
                        } elseif (isset($answer['answer'])) {
                            $answer_text = $answer['answer'];
                        }

                        $formatted_answers[] = array(
                            'index'   => $idx,
                            'text'    => esc_html($answer_text),
                            'correct' => $is_correct,
                        );
                    }
                }

                // MasterStudy stores correct answer index separately in 'correct_answer' meta
                // It can be a single index (int/string) or array of indices
                $correct_answer = get_post_meta($q_id, 'correct_answer', true);
                if ($correct_answer === '' || $correct_answer === null) {
                    $correct_answer = get_post_meta($q_id, 'right_answer', true);
                }

                // Re-map correct flag using the correct_answer meta
                if ($correct_answer !== '' && $correct_answer !== null && $correct_answer !== false) {
                    $correct_indices = is_array($correct_answer)
                        ? array_map('intval', $correct_answer)
                        : array(intval($correct_answer));

                    foreach ($formatted_answers as &$ans) {
                        $ans['correct'] = in_array($ans['index'], $correct_indices);
                    }
                    unset($ans);
                }

                $questions[] = array(
                    'id'       => $q_id,
                    'title'    => html_entity_decode(wp_strip_all_tags($q_post->post_title), ENT_QUOTES, 'UTF-8'),
                    'type'     => $q_type,
                    'image'    => $image_url ?: '',
                    'answers'  => $formatted_answers,
                );
            }
        }

        $passing_grade = get_post_meta($quiz_id, 'passing_grade', true) ?: 70;
        $duration      = get_post_meta($quiz_id, 'duration', true) ?: '';

        return rest_ensure_response(array(
            'quiz_id'       => $quiz_id,
            'course_id'     => $course_id,
            'title'         => esc_html($post->post_title),
            'passing_grade' => intval($passing_grade),
            'duration'      => $duration,
            'questions'     => $questions,
        ));
    }

    // ── 7. SUBMIT QUIZ ────────────────────────────────
    public function submit_quiz(WP_REST_Request $request) {
        $quiz_id   = intval($request->get_param('quiz_id'));
        $course_id = intval($request->get_param('course_id'));
        $user_id   = $request->get_param('authenticated_user_id');
        $answers   = $request->get_param('answers'); // array of {question_id, answer_index}

        if (!$quiz_id || !$answers) {
            return new WP_Error('missing_params', 'quiz_id and answers required.', array('status' => 400));
        }

        $question_ids   = get_post_meta($quiz_id, 'questions', true);
        if (!empty($question_ids) && is_string($question_ids)) {
            $question_ids = array_filter(array_map('trim', explode(',', $question_ids)));
        }
        $total          = is_array($question_ids) ? count($question_ids) : 0;
        $correct        = 0;

        foreach ((array)$answers as $answer) {
            $q_id    = intval($answer['question_id']);
            $a_index = intval($answer['answer_index']);
            $stored  = get_post_meta($q_id, 'answers', true);
            if (!empty($stored) && isset($stored[$a_index])) {
                $ans = $stored[$a_index];
                // MasterStudy stores correct as string "true"/"false" in isTrue/is_true/correct keys
                $is_correct = false;
                if (isset($ans['isTrue']))   $is_correct = ($ans['isTrue']   === 'true' || $ans['isTrue']   === true);
                elseif (isset($ans['is_true'])) $is_correct = ($ans['is_true'] === 'true' || $ans['is_true'] === true);
                elseif (isset($ans['correct']))  $is_correct = ($ans['correct']  === 'true' || $ans['correct']  === true);
                if ($is_correct) $correct++;
            }
        }

        $score        = $total > 0 ? round(($correct / $total) * 100) : 0;
        $passing      = intval(get_post_meta($quiz_id, 'passing_grade', true) ?: 70);
        $passed       = $score >= $passing;

        // Save result in user meta
        update_user_meta($user_id, "stm_lms_quiz_{$quiz_id}_result", array(
            'score'   => $score,
            'passed'  => $passed,
            'correct' => $correct,
            'total'   => $total,
            'date'    => date('Y-m-d H:i:s'),
        ));

        if ($passed) {
            $this->mark_lesson_complete_internal($user_id, $course_id, $quiz_id);
        }

        return rest_ensure_response(array(
            'quiz_id'  => $quiz_id,
            'score'    => $score,
            'passed'   => $passed,
            'correct'  => $correct,
            'total'    => $total,
            'message'  => $passed ? 'Congratulations! You passed.' : "Score: {$score}%. Required: {$passing}%.",
        ));
    }

    // ── 8. ASSIGNMENT ─────────────────────────────────
    public function get_assignment(WP_REST_Request $request) {
        $assignment_id = intval($request->get_param('assignment_id'));
        $course_id     = intval($request->get_param('course_id'));

        if (!$assignment_id) {
            return new WP_Error('missing_param', 'assignment_id is required.', array('status' => 400));
        }

        $post = get_post($assignment_id);
        if (!$post) {
            return new WP_Error('not_found', 'Assignment not found.', array('status' => 404));
        }

        $content      = apply_filters('the_content', $post->post_content);
        $max_words    = get_post_meta($assignment_id, 'max_words', true) ?: '';
        $time_limit   = get_post_meta($assignment_id, 'time_limit', true) ?: '';
        $passing_grade= get_post_meta($assignment_id, 'passing_grade', true) ?: 70;

        return rest_ensure_response(array(
            'assignment_id' => $assignment_id,
            'course_id'     => $course_id,
            'title'         => esc_html($post->post_title),
            'content'       => $content,
            'max_words'     => $max_words,
            'time_limit'    => $time_limit,
            'passing_grade' => intval($passing_grade),
        ));
    }

    // ── 9. MARK LESSON COMPLETE ───────────────────────
    public function mark_lesson_complete(WP_REST_Request $request) {
        $lesson_id = intval($request->get_param('lesson_id'));
        $course_id = intval($request->get_param('course_id'));
        $user_id   = $request->get_param('authenticated_user_id');

        if (!$lesson_id || !$course_id) {
            return new WP_Error('missing_params', 'lesson_id and course_id required.', array('status' => 400));
        }

        $this->mark_lesson_complete_internal($user_id, $course_id, $lesson_id);

        return rest_ensure_response(array(
            'success'   => true,
            'lesson_id' => $lesson_id,
            'message'   => 'Lesson marked as complete.',
        ));
    }

    private function mark_lesson_complete_internal($user_id, $course_id, $lesson_id) {
        $completed = get_user_meta($user_id, "stm_lms_{$course_id}_completed", true);
        if (!is_array($completed)) $completed = array();
        if (!in_array($lesson_id, $completed)) {
            $completed[] = $lesson_id;
            update_user_meta($user_id, "stm_lms_{$course_id}_completed", $completed);
        }

        // Recalculate progress
        $curriculum = get_post_meta($course_id, 'curriculum', true);
        $total = 0;
        if (!empty($curriculum) && is_array($curriculum)) {
            foreach ($curriculum as $section) {
                if (!empty($section['lessons'])) $total += count($section['lessons']);
            }
        }
        if ($total > 0) {
            $progress = round((count($completed) / $total) * 100);
            update_post_meta($course_id, "progress_{$user_id}", $progress);
        }
    }

    // ── 10. PROGRESS ──────────────────────────────────
    public function get_progress(WP_REST_Request $request) {
        $course_id = intval($request->get_param('course_id'));
        $user_id   = $request->get_param('authenticated_user_id');

        $progress  = get_post_meta($course_id, "progress_{$user_id}", true) ?: 0;
        $completed = get_user_meta($user_id, "stm_lms_{$course_id}_completed", true);

        return rest_ensure_response(array(
            'course_id'        => $course_id,
            'progress_percent' => intval($progress),
            'completed_lessons'=> is_array($completed) ? $completed : array(),
        ));
    }

    // ── CERTIFICATES ───────────────────────────────────
    public function get_certificates(WP_REST_Request $request) {
        $user_id = $request->get_param('authenticated_user_id');
        global $wpdb;

        // Find all certificate codes for this user
        // Pattern: stm_lms_certificate_code_{course_id}
        $cert_rows = $wpdb->get_results($wpdb->prepare(
            "SELECT meta_key, meta_value FROM {$wpdb->usermeta}
             WHERE user_id = %d AND meta_key LIKE %s",
            $user_id, 'stm_lms_certificate_code_%'
        ));

        $certificates = array();

        foreach ($cert_rows as $row) {
            // Extract course_id from key: stm_lms_certificate_code_{course_id}
            $course_id = intval(str_replace('stm_lms_certificate_code_', '', $row->meta_key));
            if (!$course_id) continue;

            $cert_code = $row->meta_value;
            $course_post = get_post($course_id);
            if (!$course_post) continue;

            $thumbnail = get_the_post_thumbnail_url($course_id, 'medium');

            // Build certificate view/download URL
            $cert_url = get_permalink($course_id);

            // Try to find the actual certificate post
            $cert_post = $wpdb->get_row($wpdb->prepare(
                "SELECT ID FROM {$wpdb->posts}
                 WHERE post_type = 'stm-certificates' AND post_status = 'publish'
                 LIMIT 1"
            ));

            // MasterStudy certificate view URL (the /certificate/ permalink)
            $view_url = home_url('/certificate/' . $cert_code . '/');

            // MasterStudy generates PDF via AJAX - build the admin-ajax URL
            $download_url = admin_url('admin-ajax.php')
                . '?action=stm_lms_check_certificate_code'
                . '&code=' . urlencode($cert_code)
                . '&pdf=1'
                . '&nonce=' . wp_create_nonce('stm_lms_check_certificate_code');

            $certificates[] = array(
                'course_id'    => $course_id,
                'course_title' => html_entity_decode($course_post->post_title, ENT_QUOTES, 'UTF-8'),
                'course_image' => $thumbnail ?: '',
                'cert_code'    => $cert_code,
                'view_url'     => $view_url,
                'download_url' => $download_url,
                'issued_date'  => get_the_date('Y-m-d', $course_id),
            );
        }

        return rest_ensure_response(array(
            'user_id'      => $user_id,
            'certificates' => $certificates,
        ));
    }


    // ── DEBUG: diagnose missing lessons for a course ──
    public function debug_curriculum(WP_REST_Request $request) {
        $course_id = intval($request->get_param('course_id'));
        if (!$course_id) return new WP_Error('missing', 'course_id required', array('status' => 400));

        global $wpdb;

        // 1. Raw 'curriculum' post meta, unserialized as-is
        $curriculum_meta = get_post_meta($course_id, 'curriculum', true);

        // 2. Every post whose post_parent is this course, regardless of type/status
        $direct_children = $wpdb->get_results($wpdb->prepare(
            "SELECT ID, post_title, post_type, post_status, menu_order FROM {$wpdb->posts}
             WHERE post_parent = %d ORDER BY menu_order ASC",
            $course_id
        ));

        // 3. Every distinct (post_type, post_status) combo anywhere in the DB
        //    that looks like lesson/quiz/assignment content — helps catch
        //    custom post types or statuses this plugin doesn't know about yet.
        $lesson_like_types = $wpdb->get_results(
            "SELECT post_type, post_status, COUNT(*) as cnt FROM {$wpdb->posts}
             WHERE post_type LIKE '%lesson%' OR post_type LIKE '%quiz%'
                OR post_type LIKE '%assignment%' OR post_type LIKE '%stm%'
             GROUP BY post_type, post_status
             ORDER BY post_type, post_status"
        );

        // 4. Section posts found by course_id meta or post_parent (any status)
        $section_posts_by_meta = get_posts(array(
            'post_type'      => array('stm-course-sections', 'section', 'stm_lms_sections', 'stm-course-section'),
            'post_status'    => 'any',
            'posts_per_page' => -1,
            'meta_query'     => array(
                array('key' => 'course_id', 'value' => $course_id, 'compare' => '='),
            ),
        ));
        $section_posts_by_parent = get_posts(array(
            'post_type'      => array('stm-course-sections', 'section', 'stm_lms_sections', 'stm-course-section'),
            'post_status'    => 'any',
            'post_parent'    => $course_id,
            'posts_per_page' => -1,
        ));

        // 5. Every lesson/quiz/assignment post, any status, whose post_parent
        //    is either the course itself or one of the section posts above.
        $section_ids = array_merge(
            wp_list_pluck($section_posts_by_meta, 'ID'),
            wp_list_pluck($section_posts_by_parent, 'ID')
        );
        $possible_parents = array_unique(array_merge(array($course_id), $section_ids));

        $all_lesson_like_posts = get_posts(array(
            'post_type'      => array('stm-lessons', 'stm-quizzes', 'stm-assignments', 'stm_lms_lessons', 'stm_lms_quizzes', 'stm_lms_assignments', 'lesson', 'quiz', 'assignment'),
            'post_status'    => 'any',
            'post_parent__in'=> $possible_parents,
            'posts_per_page' => -1,
        ));

        // 6. Reverse lookup: find lesson/quiz/assignment posts whose OWN
        //    postmeta references this course_id (the site may link lessons
        //    to courses via a meta key on the lesson, not post_parent).
        $reverse_linked = $wpdb->get_results($wpdb->prepare(
            "SELECT p.ID, p.post_title, p.post_type, p.post_status, pm.meta_key, pm.meta_value
             FROM {$wpdb->posts} p
             INNER JOIN {$wpdb->postmeta} pm ON p.ID = pm.post_id
             WHERE p.post_type IN ('stm-lessons','stm-quizzes','stm-assignments','stm_lms_lessons','stm_lms_quizzes','stm_lms_assignments')
               AND pm.meta_value = %s
             LIMIT 50",
            (string) $course_id
        ));

        // 6b. Same, but LIKE match — catches serialized arrays/strings that
        //     contain the course_id as a substring (e.g. a:1:{i:0;s:4:"7685";})
        $reverse_linked_like = $wpdb->get_results($wpdb->prepare(
            "SELECT p.ID, p.post_title, p.post_type, p.post_status, pm.meta_key, pm.meta_value
             FROM {$wpdb->posts} p
             INNER JOIN {$wpdb->postmeta} pm ON p.ID = pm.post_id
             WHERE p.post_type IN ('stm-lessons','stm-quizzes','stm-assignments','stm_lms_lessons','stm_lms_quizzes','stm_lms_assignments')
               AND pm.meta_key IN ('course_id','stm_lms_course_id')
               AND pm.meta_value LIKE %s
             LIMIT 50",
            '%' . $wpdb->esc_like((string) $course_id) . '%'
        ));

        // 6d. Some lessons store course_id as the COURSE TITLE (a plain
        //     string) instead of the numeric course post ID — confirmed by
        //     raw_course_id_meta_samples_any_lesson showing values like
        //     "Cybersecurity Basics" and "AI". Check for that here.
        $course_post_for_title = get_post($course_id);
        $course_title_matches = array();
        if ($course_post_for_title) {
            $course_title_matches = $wpdb->get_results($wpdb->prepare(
                "SELECT p.ID, p.post_title, p.post_type, p.post_status, pm.meta_key, pm.meta_value
                 FROM {$wpdb->posts} p
                 INNER JOIN {$wpdb->postmeta} pm ON p.ID = pm.post_id
                 WHERE p.post_type IN ('stm-lessons','stm-quizzes','stm-assignments','stm_lms_lessons','stm_lms_quizzes','stm_lms_assignments')
                   AND pm.meta_key IN ('course_id','stm_lms_course_id')
                   AND pm.meta_value = %s
                 LIMIT 50",
                $course_post_for_title->post_title
            ));
        }
        //     stm-lessons post, regardless of value, so we can see the
        //     actual storage format (plain int, serialized array, etc.)
        $raw_course_id_samples = $wpdb->get_results(
            "SELECT p.ID, p.post_title, pm.meta_key, pm.meta_value
             FROM {$wpdb->posts} p
             INNER JOIN {$wpdb->postmeta} pm ON p.ID = pm.post_id
             WHERE p.post_type = 'stm-lessons'
               AND pm.meta_key IN ('course_id','stm_lms_course_id')
             LIMIT 20"
        );

        // 7. All distinct meta_keys used on stm-lessons posts, so we can see
        //    which one is most likely the course-link field.
        $lesson_meta_keys = $wpdb->get_col(
            "SELECT DISTINCT pm.meta_key FROM {$wpdb->postmeta} pm
             INNER JOIN {$wpdb->posts} p ON p.ID = pm.post_id
             WHERE p.post_type = 'stm-lessons'
             ORDER BY pm.meta_key"
        );

        // 9. Check for MasterStudy custom DB tables (not standard WP posts) —
        //    some plugin versions store curriculum/section structure in
        //    their own tables rather than posts/postmeta entirely.
        $custom_tables = $wpdb->get_col(
            "SELECT TABLE_NAME FROM information_schema.TABLES
             WHERE TABLE_SCHEMA = DATABASE()
               AND (TABLE_NAME LIKE '%stm%' OR TABLE_NAME LIKE '%lms%' OR TABLE_NAME LIKE '%curriculum%' OR TABLE_NAME LIKE '%course%')
             ORDER BY TABLE_NAME"
        );

        // For each candidate custom table, grab its columns so we know
        // whether it's relevant, plus a couple of sample rows if it looks
        // like it might reference this course_id.
        $custom_table_info = array();
        foreach ($custom_tables as $tbl) {
            $columns = $wpdb->get_col($wpdb->prepare(
                "SELECT COLUMN_NAME FROM information_schema.COLUMNS
                 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s
                 ORDER BY ORDINAL_POSITION",
                $tbl
            ));
            $entry = array('columns' => $columns, 'sample_rows_for_this_course' => array());

            // If the table has a column that looks like a course reference,
            // try pulling rows matching this course_id.
            $course_col_candidates = array_values(array_filter($columns, function($c) {
                return stripos($c, 'course_id') !== false || $c === 'course';
            }));
            if (!empty($course_col_candidates)) {
                $col = $course_col_candidates[0];
                // Table/column names can't be parameterized; both come from
                // information_schema so they're safe identifiers, not user input.
                $rows = $wpdb->get_results(
                    "SELECT * FROM `{$tbl}` WHERE `{$col}` = " . intval($course_id) . " LIMIT 20"
                );
                $entry['sample_rows_for_this_course'] = $rows;
            }
            $custom_table_info[$tbl] = $entry;
        }

        // 10. ID-proximity scan: we know lesson 7942 ("What's included in
        //     this Course") genuinely belongs to this course (confirmed via
        //     the user's started-lesson tracking). MasterStudy typically
        //     bulk-creates a course's lessons as a contiguous ID block, and
        //     titles like "Lesson 1"/"MCQ Lesson 1" are reused across many
        //     courses, so title/meta matching alone is unreliable. Scan a
        //     window of IDs around every currently-known real lesson ID and
        //     show their full meta so we can see the ACTUAL linking field.
        $known_real_lesson_ids = array();
        $started_keys_for_scan = $wpdb->get_col($wpdb->prepare(
            "SELECT DISTINCT meta_key FROM {$wpdb->usermeta} WHERE meta_key LIKE %s",
            'stm_lms_course_started_%_' . $course_id
        ));
        foreach ($started_keys_for_scan as $key) {
            $suffix = str_replace('stm_lms_course_started_', '', $key);
            $parts = explode('_', $suffix);
            array_pop($parts);
            $lid = intval(implode('_', $parts));
            if ($lid > 0) $known_real_lesson_ids[] = $lid;
        }

        $id_range_posts = array();
        if (!empty($known_real_lesson_ids)) {
            $anchor = min($known_real_lesson_ids);
            $range_posts = $wpdb->get_results($wpdb->prepare(
                "SELECT ID, post_title, post_type, post_status, post_parent, menu_order
                 FROM {$wpdb->posts}
                 WHERE ID BETWEEN %d AND %d
                   AND post_type IN ('stm-lessons','stm-quizzes','stm-assignments','stm_lms_lessons','stm_lms_quizzes','stm_lms_assignments')
                 ORDER BY ID ASC",
                $anchor - 60, $anchor + 60
            ));
            foreach ($range_posts as $rp) {
                $meta = get_post_meta($rp->ID);
                // Only keep meta keys likely to reveal the course link, to
                // keep the payload readable.
                $relevant_meta = array();
                foreach ($meta as $mk => $mv) {
                    if (stripos($mk, 'course') !== false || stripos($mk, 'section') !== false || $mk === 'order') {
                        $relevant_meta[$mk] = $mv;
                    }
                }
                $id_range_posts[] = array(
                    'ID' => $rp->ID,
                    'title' => $rp->post_title,
                    'type' => $rp->post_type,
                    'status' => $rp->post_status,
                    'parent' => $rp->post_parent,
                    'menu_order' => $rp->menu_order,
                    'relevant_meta' => $relevant_meta,
                );
            }
        }

        // 11. Direct dump of the real curriculum tables for this course
        $sections_table_dbg  = $wpdb->prefix . 'stm_lms_curriculum_sections';
        $materials_table_dbg = $wpdb->prefix . 'stm_lms_curriculum_materials';
        $real_sections = $wpdb->get_results($wpdb->prepare(
            "SELECT id, title, `order` FROM {$sections_table_dbg} WHERE course_id = %d ORDER BY `order` ASC",
            $course_id
        ));
        $real_materials_by_section = array();
        foreach ($real_sections as $rs) {
            $mats = $wpdb->get_results($wpdb->prepare(
                "SELECT post_id, post_type, `order` FROM {$materials_table_dbg} WHERE section_id = %d ORDER BY `order` ASC",
                $rs->id
            ));
            $real_materials_by_section[$rs->id] = array(
                'section_title' => $rs->title,
                'materials' => array_map(function($m) {
                    $p = get_post($m->post_id);
                    return array(
                        'post_id' => $m->post_id,
                        'post_type_in_table' => $m->post_type,
                        'actual_wp_post_type' => $p ? $p->post_type : null,
                        'title' => $p ? $p->post_title : null,
                        'order' => $m->order,
                    );
                }, $mats),
            );
        }

        // 8. Cross-check: run the real curriculum builder and report what it returned
        $built = $this->get_curriculum($request);
        $built_data = $built instanceof WP_REST_Response ? $built->get_data() : null;

        return rest_ensure_response(array(
            'course_id'                  => $course_id,
            'raw_curriculum_meta'        => $curriculum_meta,
            'direct_children_any_status' => $direct_children,
            'lesson_like_post_type_status_counts' => $lesson_like_types,
            'section_posts_found'        => array_map(function($p) {
                return array('ID' => $p->ID, 'title' => $p->post_title, 'status' => $p->post_status, 'parent' => $p->post_parent);
            }, array_merge($section_posts_by_meta, $section_posts_by_parent)),
            'lesson_like_posts_under_course_or_sections_any_status' => array_map(function($p) {
                return array('ID' => $p->ID, 'title' => $p->post_title, 'type' => $p->post_type, 'status' => $p->post_status, 'parent' => $p->post_parent);
            }, $all_lesson_like_posts),
            'reverse_linked_lessons_matching_this_course_id' => $reverse_linked,
            'reverse_linked_lessons_like_match' => $reverse_linked_like,
            'reverse_linked_lessons_matching_course_title' => $course_title_matches,
            'raw_course_id_meta_samples_any_lesson' => $raw_course_id_samples,
            'custom_db_tables_found' => $custom_table_info,
            'id_proximity_scan_around_known_real_lesson' => $id_range_posts,
            'real_curriculum_sections_and_materials' => $real_materials_by_section,
            'all_meta_keys_on_stm_lessons_posts' => $lesson_meta_keys,
            'curriculum_endpoint_result' => $built_data,
        ));
    }

    // ── DEBUG: dump raw meta for a specific lesson ────
    public function debug_lesson(WP_REST_Request $request) {
        $lesson_id = intval($request->get_param('lesson_id'));
        if (!$lesson_id) return new WP_Error('missing', 'lesson_id required', array('status' => 400));

        $post = get_post($lesson_id);
        if (!$post) return new WP_Error('not_found', 'Lesson not found.', array('status' => 404));

        global $wpdb;
        $all_meta = $wpdb->get_results($wpdb->prepare(
            "SELECT meta_key, meta_value FROM {$wpdb->postmeta} WHERE post_id = %d ORDER BY meta_key",
            $lesson_id
        ));
        $meta_out = array();
        foreach ($all_meta as $row) {
            $val = maybe_unserialize($row->meta_value);
            $meta_out[$row->meta_key] = is_array($val) || is_object($val)
                ? $val
                : (strlen((string)$val) > 500 ? substr((string)$val, 0, 500) . '...' : $val);
        }

        // Run the actual get_lesson() logic and show what it produces
        $built = $this->get_lesson($request);
        $built_data = $built instanceof WP_REST_Response ? $built->get_data() : $built;

        return rest_ensure_response(array(
            'lesson_id'        => $lesson_id,
            'post_type'        => $post->post_type,
            'post_status'      => $post->post_status,
            'post_content_len' => strlen($post->post_content),
            'post_content_sample' => substr($post->post_content, 0, 300),
            'post_excerpt'     => $post->post_excerpt,
            'all_raw_meta'     => $meta_out,
            'get_lesson_result'=> $built_data,
        ));
    }

    // ── DEBUG: dump all user meta ─────────────────────
    public function debug_user_meta(WP_REST_Request $request) {
        $user_id = $request->get_param('authenticated_user_id');
        global $wpdb;

        // Get ALL meta for this user
        $all_meta = $wpdb->get_results($wpdb->prepare(
            "SELECT meta_key, meta_value FROM {$wpdb->usermeta} WHERE user_id = %d ORDER BY meta_key",
            $user_id
        ));

        $output = array();
        foreach ($all_meta as $row) {
            $val = maybe_unserialize($row->meta_value);
            // Only include stm/lms related keys, and truncate huge values
            $key = $row->meta_key;
            $is_lms = (
                stripos($key, 'stm') !== false ||
                stripos($key, 'lms') !== false ||
                stripos($key, 'course') !== false ||
                stripos($key, 'lesson') !== false ||
                stripos($key, 'enroll') !== false
            );
            if ($is_lms) {
                $output[$key] = is_array($val) || is_object($val)
                    ? $val
                    : (strlen((string)$val) > 200 ? substr((string)$val, 0, 200) . '...' : $val);
            }
        }

        // Also get ALL post_meta keys on stm-courses posts to understand the structure
        $course_meta_keys = $wpdb->get_col(
            "SELECT DISTINCT meta_key FROM {$wpdb->postmeta}
             WHERE post_id IN (SELECT ID FROM {$wpdb->posts} WHERE post_type='stm-courses')
             ORDER BY meta_key"
        );

        // Get all user_meta keys that exist for ANY user (to find enrollment pattern)
        $all_enrollment_keys = $wpdb->get_col(
            "SELECT DISTINCT meta_key FROM {$wpdb->usermeta}
             WHERE meta_key LIKE '%stm%' OR meta_key LIKE '%lms%' OR meta_key LIKE '%course%' OR meta_key LIKE '%enroll%'
             ORDER BY meta_key"
        );

        return rest_ensure_response(array(
            'user_id'               => $user_id,
            'user_lms_meta'         => $output,
            'all_stm_user_meta_keys'=> $all_enrollment_keys,
            'course_post_meta_keys' => $course_meta_keys,
        ));
    }


    // ── DEBUG: dump quiz internals ────────────────────
    public function debug_quiz(WP_REST_Request $request) {
        $quiz_id = intval($request->get_param('quiz_id'));
        if (!$quiz_id) return new WP_Error('missing', 'quiz_id required', array('status'=>400));

        global $wpdb;

        // 1. All meta for this quiz post
        $all_meta = $wpdb->get_results($wpdb->prepare(
            "SELECT meta_key, meta_value FROM {$wpdb->postmeta} WHERE post_id = %d ORDER BY meta_key",
            $quiz_id
        ));
        $meta_out = array();
        foreach ($all_meta as $row) {
            $val = maybe_unserialize($row->meta_value);
            $meta_out[$row->meta_key] = is_array($val) ? $val : (strlen((string)$val) > 300 ? substr((string)$val,0,300).'...' : $val);
        }

        // 2. Child posts of this quiz
        $children = $wpdb->get_results($wpdb->prepare(
            "SELECT ID, post_title, post_type, post_status, menu_order FROM {$wpdb->posts}
             WHERE post_parent = %d ORDER BY menu_order ASC",
            $quiz_id
        ));

        // 3. Any posts that reference this quiz_id in their meta
        $referencing = $wpdb->get_results($wpdb->prepare(
            "SELECT p.ID, p.post_title, p.post_type, pm.meta_key FROM {$wpdb->posts} p
             INNER JOIN {$wpdb->postmeta} pm ON p.ID = pm.post_id
             WHERE pm.meta_value = %s AND p.post_status = 'publish'
             LIMIT 20",
            $quiz_id
        ));

        // 4. All distinct post_types in the database
        $post_types = $wpdb->get_col("SELECT DISTINCT post_type FROM {$wpdb->posts} WHERE post_status='publish' ORDER BY post_type");

        // 5. Sample posts of type stm-questions if it exists
        $sample_questions = $wpdb->get_results(
            "SELECT ID, post_title, post_parent FROM {$wpdb->posts}
             WHERE post_type IN ('stm-questions','stm_lms_question','question')
             AND post_status='publish' LIMIT 5"
        );

        // Dump ALL raw meta for first question post
        $first_question_meta = array();
        $first_qid = 0;
        if (!empty($meta_out['questions'])) {
            $q_ids = is_string($meta_out['questions'])
                ? array_filter(array_map('trim', explode(',', $meta_out['questions'])))
                : (array)$meta_out['questions'];
            $first_qid = intval(reset($q_ids));
            // Get ALL meta rows — raw, no filtering
            $q_all_meta = $wpdb->get_results($wpdb->prepare(
                "SELECT meta_id, meta_key, meta_value FROM {$wpdb->postmeta} WHERE post_id = %d ORDER BY meta_key",
                $first_qid
            ));
            foreach ($q_all_meta as $row) {
                $raw = $row->meta_value;
                $unserialized = maybe_unserialize($raw);
                $first_question_meta[$row->meta_key] = array(
                    'raw'          => substr($raw, 0, 500),
                    'unserialized' => $unserialized,
                );
            }
        }

        return rest_ensure_response(array(
            'quiz_id'            => $quiz_id,
            'quiz_meta'          => $meta_out,
            'child_posts'        => $children,
            'posts_referencing_this_quiz' => $referencing,
            'all_post_types'     => $post_types,
            'sample_question_posts' => $sample_questions,
            'first_question_all_meta' => $first_question_meta,
            'correct_answer_meta' => get_post_meta($first_qid, 'correct_answer', true),
            'right_answer_meta'   => get_post_meta($first_qid, 'right_answer', true),
            'isTrue_check'        => get_post_meta($first_qid, 'isTrue', true),
        ));
    }


}

new Podar_LMS_Secure_API();
