-- Run on the application database before releasing the program type dropdown.
IF COL_LENGTH('dbo.Clients', 'ProgramType') IS NULL
    ALTER TABLE dbo.Clients ADD ProgramType nvarchar(32) NULL;
