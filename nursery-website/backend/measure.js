const sqlite3 = require('sqlite3').verbose();
const fs = require('fs');
const path = require('path');

const testRows = 10000;
const productsData = Array.from({ length: testRows }).map((_, i) => ({
    id: i + 100,
    name: `Test Product ${i}`,
    category: 'test',
    description: 'test description',
    price: 10.99,
    image: '',
    soil_type: 'loam'
}));

const dbPath1 = path.resolve(__dirname, 'bench_unopt.sqlite');
const dbPath2 = path.resolve(__dirname, 'bench_opt.sqlite');

try { fs.unlinkSync(dbPath1); } catch (e) {}
try { fs.unlinkSync(dbPath2); } catch (e) {}

const db1 = new sqlite3.Database(dbPath1);

db1.serialize(() => {
    db1.run(`CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, category TEXT, description TEXT, price REAL, image TEXT, soil_type TEXT)`);

    console.time('Without Transaction (Baseline)');
    const stmt = db1.prepare(`INSERT INTO products VALUES (?, ?, ?, ?, ?, ?, ?)`);
    productsData.forEach(p => {
        stmt.run([p.id, p.name, p.category, p.description, p.price, p.image, p.soil_type]);
    });
    stmt.finalize(() => {
        console.timeEnd('Without Transaction (Baseline)');

        const db2 = new sqlite3.Database(dbPath2);
        db2.serialize(() => {
            db2.run(`CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, category TEXT, description TEXT, price REAL, image TEXT, soil_type TEXT)`);

            console.time('With Transaction (Optimized)');
            db2.run('BEGIN TRANSACTION');
            const stmt2 = db2.prepare(`INSERT INTO products VALUES (?, ?, ?, ?, ?, ?, ?)`);
            productsData.forEach(p => {
                stmt2.run([p.id, p.name, p.category, p.description, p.price, p.image, p.soil_type]);
            });
            stmt2.finalize();
            db2.run('COMMIT', () => {
                console.timeEnd('With Transaction (Optimized)');
                // Clean up files after testing
                try { fs.unlinkSync(dbPath1); } catch (e) {}
                try { fs.unlinkSync(dbPath2); } catch (e) {}
            });
        });
    });
});
