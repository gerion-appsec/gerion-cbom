;; import cryptography
(import_statement
  name: (dotted_name) @import_name
)
;; import cryptography as c
(import_statement
  name: (aliased_import
    name: (dotted_name) @import_name
  )
)
;; from cryptography.hazmat import ...
(import_from_statement
  module_name: (dotted_name) @import_from
)
